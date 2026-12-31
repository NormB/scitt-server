// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Who signs in TLS: certificates with ML-DSA
//! ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
//! [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)) beside classical ones.
//!
//! The numbers of the signatures in TLS are those of
//! [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/),
//! which is not an RFC yet. rustls has them. The mathematics comes from the library
//! that `scitt` is built with, because `rustls-openssl` has no ML-DSA.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::{self, PemObject as _};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use scitt::key::KeyType;

use crate::pem::Problem;

const ML_DSA: [SignatureScheme; 3] =
    [SignatureScheme::ML_DSA_44, SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87];

/// The signatures that are taken in TLS: those of `usual` and ML-DSA, which is
/// asked for first, or with `only_ml_dsa` nothing else. `usual` is the same at
/// each call.
pub(super) fn verified(
    usual: WebPkiSupportedAlgorithms,
    only_ml_dsa: bool,
) -> WebPkiSupportedAlgorithms {
    // rustls wants them for as long as the program runs, so they are made once.
    static SETS: OnceLock<[WebPkiSupportedAlgorithms; 2]> = OnceLock::new();
    let sets = SETS.get_or_init(|| {
        let own: &'static [&'static dyn SignatureVerificationAlgorithm] =
            Box::leak(Box::new(scitt::certificate::ml_dsa()));
        let own_mapping = || ML_DSA.into_iter().zip(own.chunks(1));
        let is_other = |one: &&dyn SignatureVerificationAlgorithm| {
            own.iter().all(|known| known.signature_alg_id() != one.signature_alg_id())
        };
        let others = usual.all.iter().copied().filter(is_other);
        let other_mapping =
            usual.mapping.iter().copied().filter(|(name, _)| !ML_DSA.contains(name));
        [
            WebPkiSupportedAlgorithms {
                all: Vec::leak(own.iter().copied().chain(others).collect()),
                mapping: Vec::leak(own_mapping().chain(other_mapping).collect()),
            },
            WebPkiSupportedAlgorithms { all: own, mapping: Vec::leak(own_mapping().collect()) },
        ]
    });
    sets[usize::from(only_ml_dsa)]
}

/// Whether these are the ones for `only_ml_dsa` of [`verified`].
pub(super) fn is_only_ml_dsa(signatures: &WebPkiSupportedAlgorithms) -> bool {
    signatures.mapping.iter().all(|(name, _)| ML_DSA.contains(name))
}

/// What the key in a certificate signs with. Who signed the certificate is another
/// matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    MlDsa,
    Classical,
}

impl Kind {
    pub(crate) const ALL: [Self; 2] = [Self::MlDsa, Self::Classical];

    /// In the metrics.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa => "ml-dsa",
            Self::Classical => "classical",
        }
    }
}

/// What the metrics say of the certificates, for each [`Kind`].
#[derive(Debug, Default)]
pub(crate) struct CertificateNumbers {
    is_there: [AtomicBool; 2],
    ends: [AtomicU64; 2],
    chosen: [AtomicU64; 2],
}

impl CertificateNumbers {
    pub(crate) fn is_there(&self, kind: Kind) -> bool {
        self.is_there[kind as usize].load(Relaxed)
    }

    /// When the certificate ends, in seconds since 1970. 0 if there is none, or if
    /// that cannot be read.
    pub(crate) fn end(&self, kind: Kind) -> u64 {
        self.ends[kind as usize].load(Relaxed)
    }

    pub(super) fn set(&self, kind: Kind, is_there: bool, end: Option<u64>) {
        self.is_there[kind as usize].store(is_there, Relaxed);
        self.ends[kind as usize].store(end.unwrap_or(0), Relaxed);
    }

    /// For how many handshakes it was chosen.
    pub(crate) fn chosen(&self, kind: Kind) -> u64 {
        self.chosen[kind as usize].load(Relaxed)
    }
}

/// One or two certificates, the one with ML-DSA first. A client gets the first that
/// it says it can check.
#[derive(Debug)]
pub(super) struct Certificates {
    pub(super) keys: Vec<(Kind, Arc<CertifiedKey>)>,
    pub(super) numbers: Arc<CertificateNumbers>,
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // rustls has left ML-DSA out if the client offers no cipher suite of TLS 1.3.
        let offered = hello.signature_schemes();
        let fits = |(_, key): &&(Kind, Arc<CertifiedKey>)| key.key.choose_scheme(offered).is_some();
        if let Some((kind, key)) = self.keys.iter().find(fits) {
            self.numbers.chosen[*kind as usize].fetch_add(1, Relaxed);
            return Some(Arc::clone(key));
        }
        // rustls then finds that nothing fits, and says so to the client. Without a
        // certificate it would name another reason.
        self.keys.last().map(|(_, key)| Arc::clone(key))
    }
}

/// Reads the private keys in `pem`, and gives each its certificates of `chain`. With
/// one key all of `chain` is for it. With several, the certificate of a key starts a
/// chain, which goes on until that of the next key. The second number is that of the
/// keys which are for no certificate, or for another one of the same [`Kind`]: a start
/// goes on without them.
pub(super) fn certified(
    mut chain: Vec<CertificateDer<'static>>,
    pem: &str,
    provider: &CryptoProvider,
) -> Result<(Vec<(Kind, CertifiedKey)>, usize), String> {
    let blocks = private_keys(pem);
    if blocks.len() < 2 {
        let (kind, key) = read_key(pem, provider)?;
        return certified_with(chain, kind, key).map(|one| (vec![one], 0));
    }
    let mut starts: Vec<(usize, Kind, Arc<dyn SigningKey>)> = Vec::with_capacity(blocks.len());
    for block in &blocks {
        let Ok((kind, key)) = read_key(block, provider) else { continue };
        let is_its_own = |one: &CertificateDer<'static>| {
            CertifiedKey::new(vec![one.clone()], Arc::clone(&key)).keys_match().is_ok()
        };
        if let Some(start) = chain.iter().position(is_its_own) {
            starts.push((start, kind, key));
        }
    }
    starts.sort_by_key(|(start, ..)| *start);
    let mut kinds = Vec::with_capacity(Kind::ALL.len());
    starts.retain(|(_, kind, _)| {
        let is_first = !kinds.contains(kind);
        kinds.push(*kind);
        is_first
    });
    if starts.first().is_none_or(|(start, ..)| *start != 0) {
        return Err(not_a_pair(blocks.len()));
    }
    let unused = blocks.len() - starts.len();
    let mut found = Vec::with_capacity(starts.len());
    for (start, kind, key) in starts.into_iter().rev() {
        found.push(certified_with(chain.split_off(start), kind, key)?);
    }
    Ok((found, unused))
}

fn not_a_pair(keys: usize) -> String {
    format!(
        "none of its {keys} private keys is for the first certificate. Put a certificate with a \
         key first and those that vouch for it after it, or give each certificate and its key \
         files of their own, with a second --tls-cert and --tls-key"
    )
}

/// The PEM blocks of private keys, as rustls knows them. A block without an end is
/// one too.
fn private_keys(pem: &str) -> Vec<&str> {
    const BEGIN: &str = "-----BEGIN ";
    let mut found = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        rest = &rest[start..];
        let label = rest[BEGIN.len()..].split("-----").next().unwrap_or_default();
        let end = format!("-----END {label}-----");
        let len = rest.find(&end).map_or(rest.len(), |start| start + end.len());
        let (block, after) = rest.split_at(len);
        if matches!(label, "PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PRIVATE KEY") {
            found.push(block);
        }
        rest = after;
    }
    found
}

fn read_key(pem: &str, provider: &CryptoProvider) -> Result<(Kind, Arc<dyn SigningKey>), String> {
    if let Some(key) = MlDsaKey::read(pem) {
        return Ok((Kind::MlDsa, Arc::new(key)));
    }
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|error| {
        let problem = match error {
            pem::Error::NoItemsFound => Problem::NoPrivateKey,
            _ => Problem::Unreadable,
        };
        problem.as_str()
    })?;
    let key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| "no private key that TLS can use")?;
    let is_ml_dsa = key.choose_scheme(&ML_DSA).is_some();
    Ok((if is_ml_dsa { Kind::MlDsa } else { Kind::Classical }, key))
}

/// Checks that the first certificate of `chain` is that of `key`.
fn certified_with(
    chain: Vec<CertificateDer<'static>>,
    kind: Kind,
    key: Arc<dyn SigningKey>,
) -> Result<(Kind, CertifiedKey), String> {
    let certified = CertifiedKey::new(chain, key);
    match certified.keys_match() {
        // Of some keys the library does not say the public one.
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
            Ok((kind, certified))
        }
        Err(error) => Err(error.to_string()),
    }
}

/// A key for ML-DSA, of the library that `scitt` is built with.
#[derive(Debug, Clone)]
struct MlDsaKey {
    key: Arc<scitt::signer::SigningKey>,
    scheme: SignatureScheme,
}

impl MlDsaKey {
    /// `None` if it is another kind of key, or none.
    fn read(pem: &str) -> Option<Self> {
        let key = scitt::signer::SigningKey::from_pkcs8_pem(pem).ok()?;
        let scheme = match key.public_key().key_type() {
            KeyType::MlDsa44 => SignatureScheme::ML_DSA_44,
            KeyType::MlDsa65 => SignatureScheme::ML_DSA_65,
            KeyType::MlDsa87 => SignatureScheme::ML_DSA_87,
            _ => return None,
        };
        Some(Self { key: Arc::new(key), scheme })
    }
}

impl SigningKey for MlDsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.scheme).then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.key.public_key().to_spki().into())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // It is for TLS 1.2, which has no ML-DSA.
        SignatureAlgorithm::Unknown(0)
    }
}

impl Signer for MlDsaKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.key.sign(message).map_err(|error| rustls::Error::General(error.to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(test)]
mod tests {
    use super::private_keys;

    #[test]
    fn only_private_keys_are_counted_as_such() {
        let block = |label: &str| format!("-----BEGIN {label}-----\nAA==\n-----END {label}-----");
        let (one, other) = (block("PRIVATE KEY"), block("EC PRIVATE KEY"));
        // `openssl ecparam -genkey` writes the parameters of the curve first.
        let curve = format!("{}\n{other}\n", block("EC PARAMETERS"));
        assert_eq!(private_keys(&curve), [&other]);
        let both = format!("a word\n{one}\n{}\n{other}", block("CERTIFICATE"));
        assert_eq!(private_keys(&both), [&one, &other]);
        let cut = format!("{one}\n{}", &other[..30]);
        assert_eq!(private_keys(&cut), [&one[..], &other[..30]], "it is damaged, not absent");
        assert!(private_keys("").is_empty() && private_keys("-----BEGIN ").is_empty());
    }
}
