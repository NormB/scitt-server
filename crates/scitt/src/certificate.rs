// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Issuers that are known by a certificate
//! ([RFC 9360](https://www.rfc-editor.org/rfc/rfc9360.html)): the path from the
//! certificate of the key that signed to one that the caller trusts.
//!
//! [`Statement::verify_with_certificates`](crate::statement::Statement::verify_with_certificates)
//! is the function to call. A [`TrustAnchor`] is what the caller trusts, and
//! [`PathRules`] are the choices that it has.
//!
//! # The rules
//!
//! Path validation is that of
//! [RFC 5280 section 6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6).
//! Where that text leaves a choice, the strict one is taken:
//!
//! - The certificates are in the order of the path, and **each of them is a part
//!   of it**: a statement carries no other certificate. The trusted one can be
//!   the last, or be left out.
//! - The time is that of the caller. It lies in the dates of every certificate,
//!   **the trusted one included**.
//! - An issuing certificate says that it is one (`cA`), and its path length is
//!   kept, that of the trusted one included.
//! - Key usage, where it is present, has `keyCertSign` in an issuing certificate
//!   and `digitalSignature` or `nonRepudiation` in the first one.
//! - Extended key usage, where it is present in any certificate of the path,
//!   names code signing, or a purpose that the caller named. `anyExtendedKeyUsage`
//!   is not enough.
//! - A critical extension that is not understood ends it. So do name constraints
//!   in an issuing certificate, as long as the issuer has to be in the first one:
//!   none of them could limit that name. Without this rule they are evaluated,
//!   but for those on URI and directory names, which end it.
//! - **Every signature in the path is one with ML-DSA**
//!   ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
//!   [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)) unless the caller
//!   allows classical ones.
//!
//! **Every authority under a trusted certificate can name any issuer.** Whoever
//! trusts one certificate for several issuers trusts all authorities below it to
//! keep them apart.
//!
//! **Whether a certificate was revoked is not looked at**: no list is read, and
//! nothing is fetched.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
    UnixTime, alg_id,
};
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, VerifiedPath};

use crate::crypto::Scheme;
use crate::der::{self, BIT_STRING, BOOLEAN, INTEGER, OBJECT_IDENTIFIER, SEQUENCE};
use crate::key::{KeyType, PublicKey};
use crate::signer::ecdsa_from_der;
use crate::{Category, Error};

/// The most certificates that a path is looked for in.
pub const MAX_CERTIFICATES: usize = 8;

/// The longest certificate in bytes. `webpki` reads no longer one.
const MAX_CERTIFICATE_LEN: usize = 65_535;

/// The last byte of the identifiers of extensions: 2.5.29.x.
mod extension {
    pub(super) const KEY_USAGE: u8 = 15;
    pub(super) const BASIC_CONSTRAINTS: u8 = 19;
    pub(super) const NAME_CONSTRAINTS: u8 = 30;
    pub(super) const EXTENDED_KEY_USAGE: u8 = 37;
}

/// Bits of the first byte of the key usage.
const DIGITAL_SIGNATURE: u8 = 0x80;
const NON_REPUDIATION: u8 = 0x40;
const KEY_CERT_SIGN: u8 = 0x04;

/// `id-kp-codeSigning`, 1.3.6.1.5.5.7.3.3.
const CODE_SIGNING: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x03";

const fn chain(rule: &'static str) -> Error {
    Error::new(Category::Chain, rule)
}

/// A certificate that may issue those of issuers, because the caller says so: a
/// root, or one below it. A clone shares the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustAnchor(Arc<Anchor>);

#[derive(PartialEq, Eq)]
struct Anchor {
    der: CertificateDer<'static>,
    key: PublicKey,
}

impl TrustAnchor {
    /// Reads a certificate in DER.
    ///
    /// Its dates count when a path is checked, not here.
    ///
    /// # Errors
    ///
    /// [`Category::Chain`] if it is no certificate that may issue others, or one
    /// with a critical extension that is not understood. [`Category::Key`] if
    /// its key is of no type that is supported here, and
    /// [`Category::Unsupported`] if the build does not have that type.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let der = CertificateDer::from(der.to_vec());
        let key = {
            let read = read(&der)?;
            check_issuer(&der, 0)?;
            PublicKey::from_spki(&read.subject_public_key_info())?
        };
        if !ALGORITHMS.iter().any(|known| known.key_type == key.key_type()) {
            return Err(chain("a certificate with a key of this type issues none here"));
        }
        Ok(Self(Arc::new(Anchor { der, key })))
    }

    /// The certificate in DER.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.0.der
    }

    /// Its key.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.0.key
    }

    /// The SHA-256 of the certificate, by which people compare it.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        crate::crypto::sha256(&[&self.0.der])
    }
}

/// Shows the fingerprint.
impl fmt::Debug for TrustAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustAnchor(")?;
        for byte in self.fingerprint() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// The certificates in a PEM text, in DER and in their order. They are not
/// looked at.
///
/// # Errors
///
/// [`Category::Chain`] if the text is not one or more blocks
/// `-----BEGIN CERTIFICATE-----`, or has more than [`MAX_CERTIFICATES`]. Text
/// between the blocks is refused too.
pub fn read_pem(pem: &str) -> Result<Vec<Vec<u8>>, Error> {
    const END: &str = "-----END CERTIFICATE-----";
    let mut found = Vec::new();
    for block in pem.trim().split_inclusive(END) {
        if found.len() == MAX_CERTIFICATES {
            return Err(chain("there are too many certificates"));
        }
        let body = block
            .trim_start()
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|rest| rest.strip_suffix(END))
            .ok_or(chain("the text is not PEM blocks of certificates"))?;
        let base64: String = body.split_ascii_whitespace().collect();
        found.push(STANDARD.decode(base64).map_err(|_| chain("a PEM block is not base64"))?);
    }
    if found.is_empty() {
        return Err(chain("the text has no certificate"));
    }
    Ok(found)
}

/// Whether the certificate is signed with ML-DSA-65 or ML-DSA-87
/// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). The signature is
/// not checked; `false` for what is no certificate.
#[must_use]
pub fn is_post_quantum(certificate: &[u8]) -> bool {
    let content = der::whole(SEQUENCE, certificate);
    let algorithm = content.and_then(|content| der::items(content).nth(1));
    algorithm.is_some_and(|(_, found)| {
        ALGORITHMS[..POST_QUANTUM].iter().any(|known| known.signature.as_ref() == found)
    })
}

/// The public key in a certificate in DER, of which nothing else is checked.
///
/// # Errors
///
/// [`Category::Chain`] if it is no certificate that can be read, and those of a
/// key that is of no type for this build.
pub fn key(certificate: &[u8]) -> Result<PublicKey, Error> {
    let der = CertificateDer::from(certificate);
    PublicKey::from_spki(&read(&der)?.subject_public_key_info())
}

/// Whether a certificate in DER has `uri` among its alternative names, as a URI,
/// byte for byte. The common name does not count.
#[must_use]
pub fn names(certificate: &[u8], uri: &str) -> bool {
    let der = CertificateDer::from(certificate);
    read(&der).is_ok_and(|read| has_name(&read, uri))
}

/// Whether `time`, in seconds since 1970, is within the dates of a certificate in
/// DER. Nothing else is checked, and `false` is also for what is no certificate.
#[must_use]
pub fn is_valid_at(certificate: &[u8], time: u64) -> bool {
    check_dates(&CertificateDer::from(certificate), time).is_ok()
}

/// A purpose for which a certificate can be issued: an object identifier in its
/// extended key usage.
///
/// ```
/// use scitt::certificate::KeyPurpose;
///
/// let document_signing: KeyPurpose = "1.3.6.1.5.5.7.3.36".parse()?;
/// assert!("1.3.6.01".parse::<KeyPurpose>().is_err());
/// # Ok::<(), scitt::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPurpose(Vec<u8>);

impl FromStr for KeyPurpose {
    type Err = Error;

    /// Reads numbers with dots between them, in their one form.
    fn from_str(text: &str) -> Result<Self, Error> {
        const RULE: Error = chain("a purpose is not an object identifier such as 1.3.6.1");
        let number = |part: &str| {
            let digits = part.bytes().all(|byte| byte.is_ascii_digit());
            let shortest = part == "0" || !part.starts_with('0');
            if digits && shortest { part.parse::<u32>().ok() } else { None }
        };
        let numbers: Option<Vec<u32>> = text.split('.').map(number).collect();
        let numbers = numbers.ok_or(RULE)?;
        let [first @ 0..=2, second, rest @ ..] = numbers.as_slice() else { return Err(RULE) };
        if *first < 2 && *second >= 40 {
            return Err(RULE);
        }
        let mut out = Vec::new();
        let joined = u64::from(*first) * 40 + u64::from(*second);
        for number in std::iter::once(joined).chain(rest.iter().copied().map(u64::from)) {
            for part in (0..5).rev() {
                let left = number >> (7 * part);
                if left != 0 || part == 0 {
                    // Seven bits, and whether more follow.
                    out.push((left & 0x7f) as u8 | if part == 0 { 0 } else { 0x80 });
                }
            }
        }
        Ok(Self(out))
    }
}

/// What a caller can choose about a path. The default is the strictest that
/// certificates in use can meet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathRules {
    /// Take classical signatures in the path beside ML-DSA: `false`. They are
    /// ECDSA with P-256 and SHA-256 or P-384 and SHA-384, Ed25519, and RSA
    /// (PKCS #1 v1.5) with SHA-256, SHA-384 or SHA-512.
    pub allow_classical: bool,
    /// The first certificate has the issuer of the statement as a URI among its
    /// alternative names, byte for byte: `true`. **Without this rule everybody
    /// with a certificate under the trusted one can speak as this issuer.**
    pub issuer_in_certificate: bool,
    /// `None`: a certificate without extended key usage is taken, and one with it
    /// only if that names code signing. With purposes, the first certificate must
    /// have the extension, and each that has it must name one of these.
    pub purposes: Option<Vec<KeyPurpose>>,
}

impl Default for PathRules {
    fn default() -> Self {
        Self { allow_classical: false, issuer_in_certificate: true, purposes: None }
    }
}

impl PathRules {
    /// Whether a path to `anchor` can be good by these rules at all.
    ///
    /// # Errors
    ///
    /// [`Category::Chain`] if its key is classical and that is not allowed, if
    /// its extended key usage has none of the purposes, or if it has name
    /// constraints and the issuer has to be in the certificate.
    pub fn check_anchor(&self, anchor: &TrustAnchor) -> Result<(), Error> {
        if !self.allow_classical && !anchor.key().key_type().is_post_quantum() {
            return Err(NOT_TAKEN);
        }
        self.check_issuer(anchor.as_der())
    }

    /// The rules for each certificate that issues others.
    fn check_issuer(&self, der: &[u8]) -> Result<(), Error> {
        // Whoever set them wants to hold the authority to some names. webpki
        // evaluates none for URIs, so the issuer could have any name.
        if self.issuer_in_certificate && extension(der, extension::NAME_CONSTRAINTS).is_some() {
            return Err(chain(
                "an issuing certificate has name constraints, which are not evaluated for the issuer",
            ));
        }
        self.check_purpose(der, false)
    }

    fn check_purpose(&self, certificate: &[u8], is_first: bool) -> Result<(), Error> {
        let Some(found) = extension(certificate, extension::EXTENDED_KEY_USAGE) else {
            return if is_first && self.purposes.is_some() {
                Err(chain("the first certificate names no purpose (extended key usage)"))
            } else {
                Ok(())
            };
        };
        let wanted = |found: &[u8]| match &self.purposes {
            None => found == CODE_SIGNING,
            Some(purposes) => purposes.iter().any(|purpose| purpose.0 == found),
        };
        let mut found = der::whole(SEQUENCE, found).map(der::items).into_iter().flatten();
        if found.any(|(tag, found)| tag == OBJECT_IDENTIFIER && wanted(found)) {
            return Ok(());
        }
        Err(chain("a certificate is for other purposes (extended key usage)"))
    }
}

/// A path that was checked: from the certificate of an issuer to a trusted one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct CertificatePath {
    /// The issuer's first, without the trusted one.
    certificates: Vec<CertificateDer<'static>>,
    anchor: TrustAnchor,
    key: PublicKey,
}

impl CertificatePath {
    /// Looks for the path of `chain`, the issuer's certificate first, to one of
    /// `anchors`, and checks it at `time`, in seconds since 1970.
    ///
    /// The rule about the issuer's name is for the caller, who knows the name:
    /// see [`names`](Self::names).
    ///
    /// # Errors
    ///
    /// [`Category::CertificateTime`] if `time` is not within the dates of a
    /// certificate. [`Category::Chain`] for every other rule of this
    /// [module](self), and [`Category::Key`] or [`Category::Unsupported`] if the
    /// key of the first certificate is of no type that this build has.
    pub fn check(
        chain: &[&[u8]],
        anchors: &[TrustAnchor],
        rules: &PathRules,
        time: u64,
    ) -> Result<Self, Error> {
        Self::find(chain, anchors, rules, time, None)
    }

    /// [`check`](Self::check), and if there is an `issuer`, that the first
    /// certificate has this name.
    ///
    /// Everybody can send certificates, so all that costs little comes before
    /// the first signature is checked.
    pub(crate) fn find(
        chain: &[&[u8]],
        anchors: &[TrustAnchor],
        rules: &PathRules,
        time: u64,
        issuer: Option<&str>,
    ) -> Result<Self, Error> {
        if chain.len() > MAX_CERTIFICATES {
            return Err(self::chain("there are too many certificates"));
        }
        let all: Vec<CertificateDer<'_>> =
            chain.iter().map(|der| CertificateDer::from(*der)).collect();
        let Some((first, mut above)) = all.split_first() else {
            return Err(self::chain("there is no certificate"));
        };
        let first_read = read(first)?;
        let top = check_order(&first_read, above)?;
        if issuer.is_some_and(|uri| !has_name(&first_read, uri)) {
            let rule = "the first certificate does not have the issuer as a URI name";
            return Err(Error::new(Category::CertificateName, rule));
        }

        // The trusted one can be the last. Then the path ends there.
        let sent = above.split_last().and_then(|(last, rest)| {
            let anchor = anchors.iter().find(|anchor| anchor.0.der == *last)?;
            Some((rest, std::slice::from_ref(anchor)))
        });
        let (candidates, by_name) = match sent {
            Some((rest, anchor)) => {
                above = rest;
                (anchor, None)
            }
            None => (anchors, Some(top.as_slice())),
        };

        check_dates(first, time)?;
        check_key_usage(first, DIGITAL_SIGNATURE | NON_REPUDIATION)?;
        rules.check_purpose(first, true)?;
        for (below, der) in above.iter().enumerate() {
            check_dates(der, time)?;
            check_issuer(der, below)?;
            rules.check_issuer(der)?;
        }
        // Of several with one name and key, as after a renewal, any will do.
        let mut unfit = None;
        let mut fit: Vec<(&TrustAnchor, rustls_pki_types::TrustAnchor<'_>)> = Vec::new();
        for anchor in candidates {
            let der = &anchor.0.der;
            if by_name.is_some_and(|name| read(der).is_ok_and(|read| read.subject() != name)) {
                continue;
            }
            let usable = check_dates(der, time)
                .and_then(|()| check_issuer(der, above.len()))
                .and_then(|()| rules.check_anchor(anchor));
            match usable {
                Ok(()) => {
                    fit.push((anchor, webpki::anchor_from_trusted_cert(der).map_err(refused)?));
                }
                Err(error) => unfit = unfit.or(Some(error)),
            }
        }
        let (anchors, trusted): (Vec<_>, Vec<_>) = fit.into_iter().unzip();
        if let (true, Some(error)) = (trusted.is_empty(), unfit) {
            return Err(error);
        }

        let known = if rules.allow_classical { ALGORITHMS } else { &ALGORITHMS[..POST_QUANTUM] };
        let known: Vec<&dyn SignatureVerificationAlgorithm> =
            known.iter().map(|known| known as &dyn SignatureVerificationAlgorithm).collect();
        let uses_all = |path: &VerifiedPath<'_>| {
            if path.intermediate_certificates().map(webpki::Cert::der).eq(above.iter().cloned()) {
                Ok(())
            } else {
                Err(webpki::Error::UnknownIssuer)
            }
        };
        let path = first_read
            .verify_for_usage(
                &known,
                &trusted,
                above,
                UnixTime::since_unix_epoch(Duration::from_secs(time)),
                AnyPurpose,
                None,
                Some(&uses_all),
            )
            .map_err(|error| match (&error, unfit) {
                // The signature can be that of the one that was left out.
                (webpki::Error::InvalidSignatureForPublicKey, Some(unfit)) => unfit,
                _ => refused(error),
            })?;
        let anchor = trusted.iter().position(|anchor| std::ptr::eq(anchor, path.anchor()));
        let anchor = anchor.map(|at| anchors[at]);
        let anchor = anchor.ok_or(self::chain("the path ends at no trusted certificate"))?;

        let key = PublicKey::from_spki(&first_read.subject_public_key_info())?;
        let certificates =
            std::iter::once(first).chain(above).map(|der| der.clone().into_owned()).collect();
        Ok(Self { certificates, anchor: anchor.clone(), key })
    }

    /// The key in the issuer's certificate.
    #[must_use]
    pub const fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The certificates in DER, the issuer's first and the trusted one last.
    pub fn certificates(&self) -> impl DoubleEndedIterator<Item = &[u8]> {
        self.all().map(AsRef::as_ref)
    }

    fn all(&self) -> impl DoubleEndedIterator<Item = &CertificateDer<'static>> {
        self.certificates.iter().chain([&self.anchor.0.der])
    }

    /// Whether the issuer's certificate [names] this URI.
    #[must_use]
    pub fn names(&self, uri: &str) -> bool {
        names(&self.certificates[0], uri)
    }

    /// Whether `time`, in seconds since 1970, is within the dates of every
    /// certificate of the path. Nothing else is checked again.
    #[must_use]
    pub fn is_valid_at(&self, time: u64) -> bool {
        self.all().all(|der| check_dates(der, time).is_ok())
    }

    /// Whether every signature in the path is post-quantum: ML-DSA,
    /// [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The one on the
    /// trusted certificate does not count, because nothing rests on it.
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        self.certificates.iter().all(|der| is_post_quantum(der))
    }
}

fn read<'a>(der: &'a CertificateDer<'_>) -> Result<EndEntityCert<'a>, Error> {
    if der.len() > MAX_CERTIFICATE_LEN {
        return Err(chain("a certificate is too long"));
    }
    EndEntityCert::try_from(der).map_err(refused)
}

/// Refuses certificates of which one is not issued by the next, as far as the
/// names say. `webpki` would find a path through them in any order.
/// Returns the name of who issued the last.
fn check_order(first: &EndEntityCert<'_>, above: &[CertificateDer<'_>]) -> Result<Vec<u8>, Error> {
    let mut issuer = first.issuer().to_vec();
    for der in above {
        let next = read(der)?;
        if next.subject() != issuer {
            return Err(chain("a certificate is not followed by that of its issuer"));
        }
        issuer = next.issuer().to_vec();
    }
    Ok(issuer)
}

fn has_name(certificate: &EndEntityCert<'_>, uri: &str) -> bool {
    certificate.valid_uri_names().any(|found| found == uri)
}

/// Checks that the certificate may issue others, with `below` issuing ones
/// between it and that of the issuer.
fn check_issuer(der: &[u8], below: usize) -> Result<(), Error> {
    const NOT_ONE: Error = chain("a certificate may not issue others");
    let found = extension(der, extension::BASIC_CONSTRAINTS).ok_or(NOT_ONE)?;
    let mut parts = der::items(der::whole(SEQUENCE, found).ok_or(NOT_ONE)?);
    if parts.next() != Some((BOOLEAN, &[0xff])) {
        return Err(NOT_ONE);
    }
    match parts.next() {
        None => {}
        Some((INTEGER, [len @ 0..=0x7f])) if below <= usize::from(*len) => {}
        Some(_) => return Err(TOO_DEEP),
    }
    check_key_usage(der, KEY_CERT_SIGN)
}

const NOT_TAKEN: Error = chain("a certificate is signed with an algorithm that is not taken here");
const TOO_DEEP: Error = chain("the path is longer than an issuing certificate allows");

/// Refuses a certificate whose key usage has none of the bits `any_of`. One
/// without the extension restricts nothing.
fn check_key_usage(der: &[u8], any_of: u8) -> Result<(), Error> {
    let Some(found) = extension(der, extension::KEY_USAGE) else {
        return Ok(());
    };
    match der::whole(BIT_STRING, found) {
        Some([_unused, bits, ..]) if bits & any_of != 0 => Ok(()),
        _ => Err(chain("the key usage of a certificate does not allow this use")),
    }
}

/// Checks the dates of any certificate, one that issues others too.
///
/// `webpki` has no function for the dates alone. It looks at them first, and
/// then refuses every certificate here: there is no issuer, or the certificate
/// is an issuer itself.
fn check_dates(der: &CertificateDer<'_>, time: u64) -> Result<(), Error> {
    let time = UnixTime::since_unix_epoch(Duration::from_secs(time));
    let read = read(der)?;
    match read.verify_for_usage(&[], &[], &[], time, AnyPurpose, None, None) {
        Err(webpki::Error::UnknownIssuer | webpki::Error::CaUsedAsEndEntity) => Ok(()),
        Err(error) => Err(refused(error)),
        Ok(_) => Err(chain("a certificate has no dates that could be checked")),
    }
}

/// The content of an extension 2.5.29.`id` of a certificate that `webpki` read.
/// `webpki` hands out neither the key usage nor the purposes.
fn extension(certificate: &[u8], id: u8) -> Option<&[u8]> {
    const EXTENSIONS: u8 = 0xa3;
    let (to_be_signed, _) = der::item(SEQUENCE, der::whole(SEQUENCE, certificate)?)?;
    let (_, extensions) = der::items(to_be_signed).find(|(tag, _)| *tag == EXTENSIONS)?;
    der::items(der::whole(SEQUENCE, extensions)?).find_map(|(_, extension)| {
        let mut parts = der::items(extension);
        let (_, found) = parts.next()?;
        (found == [0x55, 0x1d, id]).then(|| parts.last())?.map(|(_, content)| content)
    })
}

/// The category and the rule for an error of `webpki`.
#[expect(clippy::needless_pass_by_value, reason = "it is given to map_err")]
fn refused(error: webpki::Error) -> Error {
    use webpki::Error as E;
    match error {
        E::CertExpired { .. } => {
            Error::new(Category::CertificateTime, "a certificate has expired at this time")
        }
        E::CertNotValidYet { .. } => {
            Error::new(Category::CertificateTime, "a certificate is not valid yet at this time")
        }
        E::InvalidCertValidity => {
            Error::new(Category::CertificateTime, "a certificate ends before it begins")
        }
        E::UnknownIssuer => chain("the certificates do not lead to a trusted one"),
        E::InvalidSignatureForPublicKey => chain("a certificate is not signed by its issuer"),
        E::UnsupportedSignatureAlgorithmContext(_)
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => NOT_TAKEN,
        E::CaUsedAsEndEntity => chain("the first certificate is one that issues others"),
        E::EndEntityUsedAsCa => chain("a certificate may not issue others"),
        E::PathLenConstraintViolated => TOO_DEEP,
        E::UnsupportedCriticalExtension => {
            chain("a certificate has a critical extension that is not understood")
        }
        E::NameConstraintViolation => {
            chain("an issuing certificate does not allow a name, or its rule is not supported")
        }
        E::MaximumPathDepthExceeded => chain("the path is too long"),
        _ => chain("a certificate is malformed or of a kind that is not supported"),
    }
}

/// Leaves the purposes to [`PathRules::check_purpose`].
struct AnyPurpose;

impl ExtendedKeyUsageValidator for AnyPurpose {
    fn validate(&self, _purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

/// How certificates are signed. The signature is checked by the library that
/// this build has for all others.
#[derive(Debug)]
struct Algorithm {
    key_type: KeyType,
    scheme: Scheme,
    key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
}

const fn algorithm(
    key_type: KeyType,
    scheme: Scheme,
    key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
) -> Algorithm {
    Algorithm { key_type, scheme, key, signature }
}

/// How many of [`ALGORITHMS`] are post-quantum. They come first.
const POST_QUANTUM: usize = 2;

const ALGORITHMS: &[Algorithm] = {
    use KeyType::{Ed25519, MlDsa65, MlDsa87, P256, P384, Rsa};
    use Scheme::{RsaPkcs1, RsaPkcs1Sha384, RsaPkcs1Sha512, Usual};
    const RSA: AlgorithmIdentifier = alg_id::RSA_ENCRYPTION;
    &[
        algorithm(MlDsa65, Usual, alg_id::ML_DSA_65, alg_id::ML_DSA_65),
        algorithm(MlDsa87, Usual, alg_id::ML_DSA_87, alg_id::ML_DSA_87),
        algorithm(P256, Usual, alg_id::ECDSA_P256, alg_id::ECDSA_SHA256),
        algorithm(P384, Usual, alg_id::ECDSA_P384, alg_id::ECDSA_SHA384),
        algorithm(Ed25519, Usual, alg_id::ED25519, alg_id::ED25519),
        algorithm(Rsa, RsaPkcs1, RSA, alg_id::RSA_PKCS1_SHA256),
        algorithm(Rsa, RsaPkcs1Sha384, RSA, alg_id::RSA_PKCS1_SHA384),
        algorithm(Rsa, RsaPkcs1Sha512, RSA, alg_id::RSA_PKCS1_SHA512),
    ]
};

static ML_DSA: [Algorithm; 3] = {
    use KeyType::{MlDsa44, MlDsa65, MlDsa87};
    use Scheme::Usual;
    [
        algorithm(MlDsa44, Usual, alg_id::ML_DSA_44, alg_id::ML_DSA_44),
        algorithm(MlDsa65, Usual, alg_id::ML_DSA_65, alg_id::ML_DSA_65),
        algorithm(MlDsa87, Usual, alg_id::ML_DSA_87, alg_id::ML_DSA_87),
    ]
};

/// ML-DSA-44, ML-DSA-65 and ML-DSA-87
/// ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) in the form that rustls
/// takes, checked by the library that this build has. They are for TLS: paths of
/// issuers do not take ML-DSA-44.
#[must_use]
pub fn ml_dsa() -> [&'static dyn SignatureVerificationAlgorithm; 3] {
    ML_DSA.each_ref().map(|one| one as &dyn SignatureVerificationAlgorithm)
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = PublicKey::from_raw(self.key_type, key).map_err(|_| InvalidSignature)?;
        let fixed;
        let signature = match self.key_type {
            KeyType::P256 | KeyType::P384 => {
                fixed = ecdsa_from_der(self.key_type, signature).map_err(|_| InvalidSignature)?;
                &fixed
            }
            _ => signature,
        };
        key.verify_with(self.scheme, message, signature).map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}
