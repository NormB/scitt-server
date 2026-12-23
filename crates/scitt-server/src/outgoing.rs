// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Requests to others: a witness asks a log, and a log its witnesses. Only over
//! `https` or to this machine, for a limited time, and for an answer of limited
//! length.

use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Body, Bytes};
use hyper::client::conn::http1::SendRequest;
use hyper::header::HOST;
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{AlertDescription, CertificateError, ClientConfig};
use scitt::checkpoint;
use scitt::client::ServiceUrl;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::tls::Demands;
use crate::{Error, tls};

/// The time for one answer, from the name of the host to the last byte.
pub(crate) const TIME: Duration = Duration::from_secs(10);

/// The address of a log or of a witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    https: bool,
    host: String,
    port: u16,
    /// Host and port as written.
    authority: String,
    /// Without a `/` at the end.
    path: String,
}

impl Address {
    /// An `https` URL, or an `http` one with a loopback address.
    pub(crate) fn read(url: &str) -> Result<Self, String> {
        let url = ServiceUrl::allowing_http(url).map_err(|error| error.to_string())?.to_string();
        let uri: Uri = url.parse().map_err(|_| "it is no URL".to_owned())?;
        let (Some(authority), Some(host)) = (uri.authority(), uri.host()) else {
            return Err("it has no host".to_owned());
        };
        let host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
        let https = uri.scheme_str() == Some("https");
        if !https && !host.parse().is_ok_and(|address: IpAddr| address.is_loopback()) {
            let text = "it is not https, and http is only for a loopback address like 127.0.0.1";
            return Err(text.to_owned());
        }
        Ok(Self {
            https,
            host,
            port: uri.port_u16().unwrap_or(if https { 443 } else { 80 }),
            authority: authority.to_string(),
            path: uri.path().trim_end_matches('/').to_owned(),
        })
    }

    pub(crate) const fn is_https(&self) -> bool {
        self.https
    }

    /// The host and the port, as a request names them.
    pub(crate) fn authority(&self) -> &str {
        &self.authority
    }

    /// The path without a slash at its end.
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
}

/// The URL.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        write!(f, "{scheme}://{}{}", self.authority, self.path)
    }
}

/// Whom the certificate of the other side has to come from, and which key
/// exchanges are allowed.
#[derive(Debug)]
pub(crate) struct Caller {
    /// Only there if an address is `https`.
    tls: Option<Arc<ClientConfig>>,
    options: Options,
}

/// The names of the options that change what is asked of the other side.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Options {
    /// Allows a key exchange without ML-KEM.
    pub(crate) allow: &'static str,
    /// Demands a certificate with ML-DSA.
    pub(crate) require: &'static str,
}

impl Caller {
    /// For these addresses. `authorities` is a PEM file with the certificate
    /// authorities to trust in place of those of the system.
    pub(crate) fn new<'a>(
        addresses: impl Iterator<Item = &'a Address>,
        authorities: Option<&Path>,
        demands: Demands,
        options: Options,
    ) -> Result<Self, Error> {
        let mut has_https = false;
        for address in addresses {
            has_https |= address.https;
            if demands.post_quantum_certificate && !address.https {
                return Err(Error::new(format!(
                    "{address} is http, so nobody vouches for it, and {} demands a certificate",
                    options.require
                )));
            }
        }
        let tls = has_https.then(|| tls::client(authorities, demands)).transpose()?;
        Ok(Self { tls, options })
    }

    pub(crate) async fn get(
        &self,
        to: &Address,
        path: &str,
    ) -> Result<(StatusCode, Bytes), String> {
        self.send(Method::GET, to, path, Bytes::new()).await
    }

    pub(crate) async fn post(
        &self,
        to: &Address,
        path: &str,
        body: impl Into<Bytes>,
    ) -> Result<(StatusCode, Bytes), String> {
        self.send(Method::POST, to, path, body.into()).await
    }

    async fn send(
        &self,
        method: Method,
        to: &Address,
        path: &str,
        body: Bytes,
    ) -> Result<(StatusCode, Bytes), String> {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", to.path))
            .header(HOST, &to.authority)
            .body(Full::new(body))
            .map_err(|error| error.to_string())?;
        let answer = tokio::time::timeout(TIME, self.connect(to, request)).await;
        answer.unwrap_or_else(|_| Err("no whole answer in time".to_owned()))
    }

    async fn connect(
        &self,
        to: &Address,
        request: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, Bytes), String> {
        exchange(self.stream(to).await?, request).await
    }

    /// A connection for several requests, one after the other. It ends when it
    /// is dropped.
    pub(crate) async fn open<B>(&self, to: &Address) -> Result<SendRequest<B>, String>
    where
        B: Body<Data: Send, Error: Into<Box<dyn std::error::Error + Send + Sync>>> + Send + 'static,
    {
        let stream = TokioIo::new(self.stream(to).await?);
        let connected = hyper::client::conn::http1::handshake(stream).await;
        let (sender, connection) = connected.map_err(|error| error.to_string())?;
        tokio::spawn(connection);
        Ok(sender)
    }

    async fn stream(&self, to: &Address) -> Result<Box<dyn Stream>, String> {
        let stream = TcpStream::connect((to.host.as_str(), to.port)).await;
        let stream = stream.map_err(|error| format!("no connection: {error}"))?;
        if !to.https {
            return Ok(Box::new(stream));
        }
        let config = self.tls.as_ref().ok_or("TLS is not set up")?;
        let name = ServerName::try_from(to.host.clone()).map_err(|error| error.to_string())?;
        let stream = TlsConnector::from(Arc::clone(config)).connect(name, stream).await;
        Ok(Box::new(stream.map_err(|error| no_tls(&error, config, self.options))?))
    }
}

/// A connection, with TLS or without.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Says why there is no TLS connection, and names the option if it can help. A
/// server tells no more than that the two sides have nothing in common.
fn no_tls(error: &std::io::Error, config: &ClientConfig, options: Options) -> String {
    let found = error.get_ref().and_then(|error| error.downcast_ref());
    let nothing_in_common = matches!(
        found,
        Some(
            rustls::Error::PeerIncompatible(_)
                | rustls::Error::AlertReceived(
                    AlertDescription::HandshakeFailure
                        | AlertDescription::InsufficientSecurity
                        | AlertDescription::ProtocolVersion
                )
        )
    );
    let Options { allow, require } = options;
    let wrong_certificate = matches!(
        found,
        Some(rustls::Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithmContext { .. }
                | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. }
        ))
    );
    if tls::client_needs_ml_dsa(config) && (nothing_in_common || wrong_certificate) {
        return format!(
            "no TLS connection: {error}. {require} demands a certificate with ML-DSA (FIPS 204), \
             and probably the other side has none, or no ML-KEM (FIPS 203)"
        );
    }
    if let Some(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)) = found {
        return format!(
            "no TLS connection: {error}. The authority that signed the certificate is not one that this program trusts. If the \
             other side has two certificates, it shows the one with ML-DSA (FIPS 204): the file of \
             authorities needs the authority of that one too"
        );
    }
    if nothing_in_common && !tls::client_allows_classical(config) {
        return format!(
            "no TLS connection: {error}. TLS 1.3 with ML-KEM could not be agreed on. \
             {allow} allows a connection without it"
        );
    }
    format!("no TLS connection: {error}")
}

/// Sends one request, and reads an answer of limited length. A redirect is an
/// answer like any other, and is not followed.
async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    request: Request<Full<Bytes>>,
) -> Result<(StatusCode, Bytes), String> {
    let connected = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await;
    let (mut sender, connection) = connected.map_err(|error| error.to_string())?;
    let mut answer = pin!(async {
        let answer = sender.send_request(request).await.map_err(|error| error.to_string())?;
        let status = answer.status();
        let body = Limited::new(answer.into_body(), checkpoint::MAX_LEN).collect().await;
        Ok((status, body.map_err(|error| error.to_string())?.to_bytes()))
    });
    // The connection moves the bytes, and can end before the answer is read.
    tokio::select! {
        answer = &mut answer => return answer,
        _ = connection => {}
    }
    answer.await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_is_asked_over_https_or_on_this_machine() {
        let read = |url: &str| Address::read(url).ok().map(|log| (log.host, log.port, log.path));
        let found = |host: &str, port, path: &str| Some((host.to_owned(), port, path.to_owned()));
        assert_eq!(read("https://log.example/tlog/1"), found("log.example", 443, "/tlog/1"));
        assert_eq!(read("https://log.example:8443/"), found("log.example", 8443, ""));
        assert_eq!(read("http://127.0.0.1:80/a/"), found("127.0.0.1", 80, "/a"));
        assert_eq!(read("http://[::1]:8080"), found("::1", 8080, ""));
        for url in ["http://log.example", "http://192.0.2.1/", "ftp://log.example", "log.example"] {
            assert_eq!(read(url), None, "{url}");
        }
    }
}
