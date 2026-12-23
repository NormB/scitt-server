// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Fetches the checkpoint that a log serves.

use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::body::Bytes;
use hyper::header::HOST;
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{AlertDescription, ClientConfig};
use scitt::checkpoint;
use scitt::client::ServiceUrl;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::tls;

/// The time for one answer, from the name of the host to the last byte.
const TIME: Duration = Duration::from_secs(10);

/// The address of a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Address {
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
    pub(super) fn read(url: &str) -> Result<Self, String> {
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

    pub(super) const fn is_https(&self) -> bool {
        self.https
    }
}

/// What a log shows.
#[derive(Debug, Default)]
pub(super) struct Shown {
    /// What it serves as checkpoints.
    pub(super) checkpoints: Vec<Bytes>,
    /// Why that is not all: the log has to be asked again.
    pub(super) missing: Option<String>,
}

/// Asks for the checkpoint, and for the one that has no quorum yet if the log
/// has that address. `tls` is needed for `https`.
pub(super) async fn ask(log: &Address, tls: Option<&Arc<ClientConfig>>) -> Shown {
    let mut shown = Shown::default();
    for (path, is_optional) in [("/checkpoint", false), ("/checkpoint/newest", true)] {
        let answer = tokio::time::timeout(TIME, get(log, path, tls)).await;
        let why = match answer.unwrap_or_else(|_| Err("no whole answer in time".to_owned())) {
            Ok((StatusCode::OK, body)) => {
                shown.checkpoints.push(body);
                continue;
            }
            // The log has none, or none with a quorum.
            Ok((StatusCode::NOT_FOUND, _)) => continue,
            Ok((status, _)) if is_optional && lacks_address(status) => continue,
            Ok((status, _)) => format!("the status is {}", status.as_u16()),
            Err(why) => why,
        };
        shown.missing = Some(format!("{path}: {why}"));
    }
    shown
}

/// Whether the status says that there is nothing at an address that only some
/// logs have.
fn lacks_address(status: StatusCode) -> bool {
    status.is_client_error()
        && !matches!(status, StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS)
}

async fn get(
    log: &Address,
    path: &str,
    tls: Option<&Arc<ClientConfig>>,
) -> Result<(StatusCode, Bytes), String> {
    let request = Request::get(format!("{}{path}", log.path))
        .header(HOST, &log.authority)
        .body(Empty::<Bytes>::new())
        .map_err(|error| error.to_string())?;
    let stream = TcpStream::connect((log.host.as_str(), log.port)).await;
    let stream = stream.map_err(|error| format!("no connection: {error}"))?;
    if !log.https {
        return exchange(stream, request).await;
    }
    let config = tls.ok_or("TLS is not set up")?;
    let name = ServerName::try_from(log.host.clone()).map_err(|error| error.to_string())?;
    let stream = TlsConnector::from(Arc::clone(config)).connect(name, stream).await;
    exchange(stream.map_err(|error| no_tls(&error, config))?, request).await
}

/// Says why there is no TLS connection, and names the option if it can help. A
/// server tells no more than that the two sides have nothing in common.
fn no_tls(error: &std::io::Error, config: &ClientConfig) -> String {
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
    if nothing_in_common && !tls::client_allows_classical(config) {
        return format!(
            "no TLS connection: {error}. TLS 1.3 with ML-KEM could not be agreed on. With \
             --allow-classical-tls-to-logs the log is asked without it"
        );
    }
    format!("no TLS connection: {error}")
}

/// Sends one request, and reads an answer of limited length. A redirect is an
/// answer like any other, and is not followed.
async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    request: Request<Empty<Bytes>>,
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
