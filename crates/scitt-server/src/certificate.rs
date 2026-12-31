// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A certificate for a first try and for a private network: X.509 as in
//! [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html), written in DER by
//! hand. Of others only the end is read, to warn the operator.

use std::fs::DirBuilder;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::DnsName;
use scitt::key::KeyType;
use scitt::signer::{PrivatePem, SigningKey};

use crate::{Error, files, service};

const CERTIFICATE: &str = "cert.pem";
const KEY: &str = "key.pem";
const ML_DSA_CERTIFICATE: &str = "ml-dsa-cert.pem";
const ML_DSA_KEY: &str = "ml-dsa-key.pem";
const AUTHORITY: &str = "ca.pem";

/// The longest time for which a certificate is made, in days.
const MAX_DAYS: u16 = 397;

const DAY: u64 = 86_400;

/// The operator is warned from so long on before a certificate ends, in seconds.
const NOTICE: u64 = 14 * DAY;

/// The certificate begins so long ago, in seconds, for clocks that are behind.
const EARLIER: u64 = 3600;

const OBJECT_ID: u8 = 0x06;
const OCTETS: u8 = 0x04;
const BITS: u8 = 0x03;
const INTEGER: u8 = 0x02;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const UTF8: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
/// In a list of names: that of a host, and an address.
const DNS_NAME: u8 = 0x82;
const IP_ADDRESS: u8 = 0x87;
const TRUE: &[u8] = &[0x01, 0x01, 0xff];

const ECDSA_WITH_SHA256: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x02";
/// ML-DSA-44, ML-DSA-65 and ML-DSA-87, RFC 9881 section 2.
const ML_DSA: [&[u8]; 3] = [
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x11",
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x12",
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x13",
];
const COMMON_NAME: &[u8] = b"\x55\x04\x03";
const SERVER_AUTH: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x01";
/// The last byte of the extensions' identifiers, after 2.5.29.
const SUBJECT_KEY_ID: u8 = 14;
const KEY_USAGE: u8 = 15;
const SUBJECT_ALT_NAME: u8 = 17;
const BASIC_CONSTRAINTS: u8 = 19;
const AUTHORITY_KEY_ID: u8 = 35;
const EXTENDED_KEY_USAGE: u8 = 37;

/// Which certificates [`make_certificate`] makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MadeCertificates {
    /// One with ECDSA and P-256: `cert.pem` and `key.pem`.
    Classical,
    /// One with ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)):
    /// `ml-dsa-cert.pem` and `ml-dsa-key.pem`.
    MlDsa,
    /// Both, for [`Tls::and`](crate::Tls::and).
    Both,
}

/// Makes certificates for a service that nobody on the internet has to trust: for a
/// first try, or in a private network. In the directory `directory`, which it makes
/// if it is not there and in which nobody else may write, it makes new files:
///
/// - `cert.pem` and `ml-dsa-cert.pem`: the certificates, for these `names`.
/// - `key.pem` and `ml-dsa-key.pem`: their private keys, which only the owner can
///   read.
/// - `ca.pem`: the certificates of the authorities that signed the first ones. The
///   clients get a copy, and trust it instead of the authorities of their system.
///
/// Each authority signs one certificate, and its private key is not kept. So nobody
/// can make another one that these clients trust, not even with `key.pem` and
/// `ml-dsa-key.pem`.
///
/// A name is that of a host or an IP address. With `localhost` the addresses
/// 127.0.0.1 and `::1` are in the certificates too. They are good for `days` days, at
/// most 397. Returns the last of them as `YYYY-MM-DD`, in UTC.
///
/// **With [`Both`](MadeCertificates::Both), `ca.pem` trusts a classical authority
/// too.** Somebody who can break ECDSA can then still take the place of the service,
/// unless the client demands a certificate with ML-DSA.
///
/// # Errors
///
/// [`Error`] if a name is wrong, if there is none, if `days` is not 1 to 397, or
/// if a file is there already or cannot be written.
pub fn make_certificate(
    directory: &Path,
    names: &[String],
    days: u16,
    which: MadeCertificates,
) -> Result<String, Error> {
    let now = service::now()?;
    let classical = (KeyType::P256, CERTIFICATE, KEY);
    let ml_dsa = (KeyType::MlDsa65, ML_DSA_CERTIFICATE, ML_DSA_KEY);
    let which = match which {
        MadeCertificates::Classical => vec![classical],
        MadeCertificates::MlDsa => vec![ml_dsa],
        MadeCertificates::Both => vec![classical, ml_dsa],
    };
    // The authorities have one name, because the file for the clients has both.
    let mut authority_name = None;
    let mut files = Vec::new();
    let mut authorities = String::new();
    let mut end = 0;
    for (key_type, certificate, key) in which {
        // Its key ends with this function. It is in no file.
        let authority = SigningKey::generate(key_type)?;
        let name = authority_name.get_or_insert_with(|| name_of("scitt-server ca", &authority));
        let made = Made::new(names, now, days, &Party { name: name.clone(), key: &authority })?;
        let private = made.key.to_pkcs8_pem()?;
        files.push((certificate, Text::Public(pem(&made.certificate))));
        files.push((key, Text::Private(private)));
        authorities += &pem(&made.authority);
        end = made.end;
    }
    files.push((AUTHORITY, Text::Public(authorities)));
    match directory.metadata() {
        Ok(found) if found.is_dir() => {
            // They could put another ca.pem in the place of this one.
            if found.permissions().mode() & 0o022 != 0 {
                return Err(Error::new(format!(
                    "{}: others can write in this directory. chmod go-w, or take another one",
                    directory.display()
                )));
            }
        }
        _ => {
            // Others can enter it: ca.pem is for them.
            DirBuilder::new().mode(0o755).create(directory).map_err(Error::file(directory))?;
            files::sync_directory(files::parent(directory))?;
        }
    }
    let files: Vec<_> =
        files.into_iter().map(|(name, text)| (directory.join(name), text)).collect();
    for (path, _) in &files {
        if path.symlink_metadata().is_ok() {
            return Err(Error::new(format!("{}: the file exists already", path.display())));
        }
    }
    for (index, (path, text)) in files.iter().enumerate() {
        let written = match text {
            // Clients can be other users.
            Text::Public(text) => files::write_new_with(path, text, 0o644),
            Text::Private(text) => files::write_new(path, text.as_str()),
        };
        if let Err(error) = written {
            for (written, _) in &files[..index] {
                let _ = std::fs::remove_file(written);
            }
            return Err(error);
        }
    }
    files::sync_directory(directory)?;
    Ok(day_of(end))
}

/// What is in a file. A private key is wiped from memory after use.
enum Text {
    Public(String),
    Private(PrivatePem),
}

/// The last second in which a certificate is good, since 1970. `None` if it
/// cannot be read here.
pub(crate) fn end_of(certificate: &[u8]) -> Option<u64> {
    let (_, certificate, _) = item(certificate)?;
    let (_, mut signed, _) = item(certificate)?;
    // Before the validity: the version if there is one, the number, the
    // algorithm and the issuer.
    let fields = if item(signed)?.0 == 0xa0 { 4 } else { 3 };
    for _ in 0..fields {
        signed = item(signed)?.2;
    }
    let (_, validity, _) = item(signed)?;
    let (kind, end, _) = item(item(validity)?.2)?;
    seconds(kind, end)
}

/// The name of who signed a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Name {
    pub(crate) der: Vec<u8>,
    /// For the operator, with nothing in it that a terminal obeys.
    pub(crate) text: String,
}

/// Who signed a certificate, and whose it is. `None` if it cannot be read here.
pub(crate) fn issuer_and_subject(certificate: &[u8]) -> Option<(Name, Name)> {
    let (_, certificate, _) = item(certificate)?;
    let (_, mut signed, _) = item(certificate)?;
    // The version if there is one, the number and the algorithm.
    let fields = if item(signed)?.0 == 0xa0 { 3 } else { 2 };
    for _ in 0..fields {
        signed = item(signed)?.2;
    }
    let (_, issuer, rest) = item(signed)?;
    let (_, _validity, rest) = item(rest)?;
    let (_, subject, _) = item(rest)?;
    Some((read_name(issuer)?, read_name(subject)?))
}

fn read_name(der: &[u8]) -> Option<Name> {
    let mut parts = Vec::new();
    let mut sets = der;
    while !sets.is_empty() {
        let (_, mut pairs, rest) = item(sets)?;
        while !pairs.is_empty() {
            let (_, pair, rest) = item(pairs)?;
            let (_, value, _) = item(item(pair)?.2)?;
            parts.push(String::from_utf8_lossy(value).escape_debug().to_string());
            pairs = rest;
        }
        sets = rest;
    }
    Some(Name { der: der.to_vec(), text: format!("\"{}\"", parts.join(", ")) })
}

/// Whether the signature of a certificate is one with ML-DSA.
pub(crate) fn is_ml_dsa_signed(certificate: &[u8]) -> bool {
    let algorithm = || {
        let (_, certificate, _) = item(certificate)?;
        let (_, algorithm, _) = item(item(certificate)?.2)?;
        Some(item(algorithm)?.1)
    };
    algorithm().is_some_and(|found| ML_DSA.contains(&found))
}

/// What the operator has to hear about the certificate in `file` that ends at
/// `end`.
pub(crate) fn warning(file: &Path, end: u64, now: u64) -> Option<String> {
    let file = file.display();
    let day = day_of(end);
    if end < now {
        return Some(format!(
            "CERTIFICATE EXPIRED: the certificate of this service in {file} was good until \
             {day}. Clients refuse it. Put a new one in its place and send a SIGHUP."
        ));
    }
    let days = (end - now) / DAY;
    (end - now <= NOTICE).then(|| {
        format!(
            "CERTIFICATE ENDS: the certificate of this service in {file} is good until {day}, for \
             {days} more days. Put a new one in its place before then and send a SIGHUP."
        )
    })
}

struct Made {
    certificate: Vec<u8>,
    /// The certificate of the authority that signed it.
    authority: Vec<u8>,
    key: SigningKey,
    /// The last second in which it is good, since 1970.
    end: u64,
}

impl Made {
    /// The key of the service has the type of the one of the authority `issuer`.
    fn new(names: &[String], now: u64, days: u16, issuer: &Party<'_>) -> Result<Self, Error> {
        if !(1..=MAX_DAYS).contains(&days) {
            return Err(Error::new(format!("a certificate is made for 1 to {MAX_DAYS} days")));
        }
        let names = subject_alt_name(names)?;
        let end = now + u64::from(days) * DAY;
        let validity = der(SEQUENCE, &[&time(now.saturating_sub(EARLIER)), &time(end)]);
        let id = issuer.key.public_key().thumbprint();
        let extensions = [
            // It is an authority, for certificates of servers and not for others
            // that sign, and signs certificates.
            extension(BASIC_CONSTRAINTS, true, &der(SEQUENCE, &[TRUE, &der(INTEGER, &[&[0]])])),
            extension(KEY_USAGE, true, &der(BITS, &[&[2, 0x04]])),
            extension(SUBJECT_KEY_ID, false, &der(OCTETS, &[&id[..20]])),
        ];
        let own = sign(issuer, issuer, &validity, &extensions)?;

        let key = SigningKey::generate(issuer.key.public_key().key_type())?;
        let subject = Party { name: name_of("scitt-server", &key), key: &key };
        let usage = der(SEQUENCE, &[&der(OBJECT_ID, &[SERVER_AUTH])]);
        let extensions = [
            // It signs handshakes.
            extension(KEY_USAGE, true, &der(BITS, &[&[7, 0x80]])),
            extension(EXTENDED_KEY_USAGE, false, &usage),
            extension(SUBJECT_ALT_NAME, false, &names),
            extension(AUTHORITY_KEY_ID, false, &der(SEQUENCE, &[&der(0x80, &[&id[..20]])])),
        ];
        let certificate = sign(issuer, &subject, &validity, &extensions)?;
        Ok(Self { certificate, authority: own, key, end })
    }
}

/// Writes a certificate for 127.0.0.1 with a key of this type, `cert`, its key,
/// `key`, and its authority, `ca`.
#[cfg(test)]
pub(crate) fn write_for_test(directory: &Path, key_type: KeyType) -> Result<(), Error> {
    let authority = SigningKey::generate(key_type)?;
    let issuer = Party { name: name_of("scitt-server ca", &authority), key: &authority };
    let made = Made::new(&["127.0.0.1".to_owned()], service::now()?, 90, &issuer)?;
    files::write_new(&directory.join("cert"), &pem(&made.certificate))?;
    files::write_new(&directory.join("key"), made.key.to_pkcs8_pem()?.as_str())?;
    files::write_new(&directory.join("ca"), &pem(&made.authority))
}

struct Party<'a> {
    name: Vec<u8>,
    key: &'a SigningKey,
}

/// The name of the owner of `key`. The owners of two keys have two names, so that
/// nobody takes one for the other.
fn name_of(what: &str, key: &SigningKey) -> Vec<u8> {
    let id = key.public_key().thumbprint();
    name(&format!("{what} {}", crate::policy::hex(&id[..4])))
}

fn sign(
    issuer: &Party<'_>,
    subject: &Party<'_>,
    validity: &[u8],
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>, Error> {
    let public = subject.key.public_key();
    let (algorithm, is_ml_dsa) = match issuer.key.public_key().key_type() {
        KeyType::MlDsa44 => (ML_DSA[0], true),
        KeyType::MlDsa65 => (ML_DSA[1], true),
        KeyType::MlDsa87 => (ML_DSA[2], true),
        _ => (ECDSA_WITH_SHA256, false),
    };
    let algorithm = der(SEQUENCE, &[&der(OBJECT_ID, &[algorithm])]);
    let signed = der(
        SEQUENCE,
        &[
            // Version 3.
            &der(0xa0, &[&der(INTEGER, &[&[2]])]),
            // A hash of a new key is as good as a random number. Not the 20 bytes
            // that are allowed: a 21st could come in front.
            &number(&public.thumbprint()[..16]),
            &algorithm,
            &issuer.name,
            validity,
            &subject.name,
            &public.to_spki(),
            &der(0xa3, &[&der(SEQUENCE, &[&extensions.concat()])]),
        ],
    );
    let raw = issuer.key.sign(&signed)?;
    let signature = if is_ml_dsa {
        raw
    } else {
        let (r, s) = raw.split_at(raw.len() / 2);
        der(SEQUENCE, &[&number(r), &number(s)])
    };
    Ok(der(SEQUENCE, &[&signed, &algorithm, &der(BITS, &[&[0], &signature])]))
}

/// The names of the service, each once.
fn subject_alt_name(names: &[String]) -> Result<Vec<u8>, Error> {
    let mut found: Vec<Vec<u8>> = Vec::new();
    let mut add = |item: Vec<u8>| {
        if !found.contains(&item) {
            found.push(item);
        }
    };
    let address = |address: IpAddr| match address {
        IpAddr::V4(address) => der(IP_ADDRESS, &[&address.octets()]),
        IpAddr::V6(address) => der(IP_ADDRESS, &[&address.octets()]),
    };
    for name in names {
        if let Ok(ip) = name.parse() {
            add(address(ip));
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if DnsName::try_from(lower.as_str()).is_err() || lower.ends_with('.') {
            return Err(Error::new(format!(
                "{name:?} is no name of a host and no IP address: a certificate has names such as \
                 log.example, without https:// and without a port"
            )));
        }
        add(der(DNS_NAME, &[lower.as_bytes()]));
        if lower == "localhost" {
            add(address(std::net::Ipv4Addr::LOCALHOST.into()));
            add(address(std::net::Ipv6Addr::LOCALHOST.into()));
        }
    }
    if found.is_empty() {
        return Err(Error::new("a certificate needs a name"));
    }
    Ok(der(SEQUENCE, &[&found.concat()]))
}

/// The first item of DER: its tag, its content, and what comes after it.
fn item(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, first], rest) = bytes.split_first_chunk()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let (len, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
        let add = |sum: usize, byte: &u8| sum.checked_mul(256)?.checked_add(usize::from(*byte));
        (len.iter().try_fold(0, add)?, rest)
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// One item of DER.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let len = content.len().to_be_bytes();
    let first = len.iter().position(|byte| *byte != 0).unwrap_or(len.len() - 1);
    let len = &len[first..];
    let mut item = vec![tag];
    if len.len() > 1 || len[0] >= 0x80 {
        // At most 8 bytes.
        item.push(0x80 | u8::try_from(len.len()).unwrap_or_default());
    }
    item.extend_from_slice(len);
    item.extend(content);
    item
}

/// A positive number from its bytes, the highest first.
fn number(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len() - 1);
    let bytes = &bytes[start..];
    let sign: &[u8] = if bytes[0] >= 0x80 { &[0] } else { &[] };
    der(INTEGER, &[sign, bytes])
}

fn extension(id: u8, is_critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if is_critical { TRUE } else { &[] };
    der(SEQUENCE, &[&der(OBJECT_ID, &[&[0x55, 0x1d, id]]), critical, &der(OCTETS, &[value])])
}

fn name(common_name: &str) -> Vec<u8> {
    let pair = [&der(OBJECT_ID, &[COMMON_NAME])[..], &der(UTF8, &[common_name.as_bytes()])];
    der(SEQUENCE, &[&der(SET, &[&der(SEQUENCE, &pair)])])
}

/// A time in seconds since 1970, as a certificate has it.
fn time(seconds: u64) -> Vec<u8> {
    let (year, month, day) = date(seconds / DAY);
    let (hour, minute, second) = (seconds % DAY / 3600, seconds % 3600 / 60, seconds % 60);
    let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    // Two digits for the year until 2049, and four from then on.
    if year < 2050 {
        der(UTC_TIME, &[&text.as_bytes()[2..]])
    } else {
        der(GENERALIZED_TIME, &[text.as_bytes()])
    }
}

/// The other way round.
fn seconds(kind: u8, text: &[u8]) -> Option<u64> {
    let digits = text.strip_suffix(b"Z")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number =
        |digits: &[u8]| digits.iter().fold(0, |sum, digit| sum * 10 + u64::from(digit - b'0'));
    let (year, rest) = match (kind, digits.len()) {
        (UTC_TIME, 12) => {
            let year = number(&digits[..2]);
            (if year < 50 { 2000 + year } else { 1900 + year }, &digits[2..])
        }
        (GENERALIZED_TIME, 14) => (number(&digits[..4]), &digits[4..]),
        _ => return None,
    };
    let part = |index: usize| number(&rest[2 * index..2 * index + 2]);
    let (month, day) = (part(0), part(1));
    if !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    // As in `date`: from 1 March on, so that a leap day is the last one.
    let (year, month) =
        if month > 2 { (year, month - 3) } else { (year.checked_sub(1)?, month + 9) };
    let day = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + day - 1;
    Some(day.checked_sub(719_468)? * DAY + part(2) * 3600 + part(3) * 60 + part(4))
}

/// The day of a time in seconds since 1970, as `YYYY-MM-DD`.
fn day_of(seconds: u64) -> String {
    let (year, month, day) = date(seconds / DAY);
    format!("{year:04}-{month:02}-{day:02}")
}

/// A time in seconds since 1970, by the calendar, for people.
pub(crate) fn utc(seconds: u64) -> String {
    let (hour, minute, second) = (seconds % DAY / 3600, seconds % 3600 / 60, seconds % 60);
    format!("{} {hour:02}:{minute:02}:{second:02} UTC", day_of(seconds))
}

/// Year, month and day of a day since 1970.
const fn date(days: u64) -> (u64, u64, u64) {
    // Counted from 1 March of the year 0, so that a leap day is the last one.
    let days = days + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 { month_from_march + 3 } else { month_from_march - 9 };
    let year = era * 400 + year_of_era;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn pem(certificate: &[u8]) -> String {
    let text = STANDARD.encode(certificate);
    let mut pem = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in text.as_bytes().chunks(64) {
        pem.extend(line.iter().copied().map(char::from));
        pem.push('\n');
    }
    pem + "-----END CERTIFICATE-----\n"
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{CertificateError, RootCertStore};

    use super::*;
    use crate::tls;

    /// 23 December 2026, 12:00.
    const NOW: u64 = 1_798_027_200;

    const KEY_TYPES: [KeyType; 2] = [KeyType::P256, KeyType::MlDsa65];

    fn made(names: &[&str], days: u16) -> Result<Made, Error> {
        made_with(KeyType::P256, names, days)
    }

    fn made_with(key_type: KeyType, names: &[&str], days: u16) -> Result<Made, Error> {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        made_at(key_type, &names, NOW, days)
    }

    fn made_at(key_type: KeyType, names: &[String], now: u64, days: u16) -> Result<Made, Error> {
        let authority = SigningKey::generate(key_type)?;
        let name = name_of("scitt-server ca", &authority);
        Made::new(names, now, days, &Party { name, key: &authority })
    }

    /// What a client says that trusts only `trusted`.
    fn verdict(made: &Made, trusted: &Made, name: &str, time: u64) -> Result<(), rustls::Error> {
        verdict_on(&[&made.certificate], trusted, name, time)
    }

    /// The first of `chain` is that of the server.
    fn verdict_on(
        chain: &[&[u8]],
        trusted: &Made,
        name: &str,
        time: u64,
    ) -> Result<(), rustls::Error> {
        checked(chain, &trusted.authority, name, time, false)
    }

    fn checked(
        chain: &[&[u8]],
        authority: &[u8],
        name: &str,
        time: u64,
        only_ml_dsa: bool,
    ) -> Result<(), rustls::Error> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(authority)).expect("a trust anchor");
        let provider = Arc::new(tls::provider(false, only_ml_dsa));
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider);
        let name = ServerName::try_from(name.to_owned()).expect("a name");
        let time = UnixTime::since_unix_epoch(Duration::from_secs(time));
        let chain: Vec<_> = chain.iter().map(|one| CertificateDer::from(*one)).collect();
        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
            verifier.build().expect("a verifier");
        verifier.verify_server_cert(&chain[0], &chain[1..], &name, &[], time).map(|_| ())
    }

    #[test]
    fn it_is_good_for_its_names_and_its_time_only() {
        for key_type in KEY_TYPES {
            good_for_its_names(key_type);
        }
    }

    fn good_for_its_names(key_type: KeyType) {
        let names = ["localhost", "Log.example", "192.0.2.7", "2001:db8::7"];
        let ours = made_with(key_type, &names, 90);
        let ours = ours.expect("a certificate");
        for name in ["localhost", "127.0.0.1", "::1", "log.example", "192.0.2.7", "2001:db8::7"] {
            assert_eq!(verdict(&ours, &ours, name, NOW), Ok(()), "{name}");
        }
        for name in ["other.example", "a.log.example", "127.0.0.2", "192.0.2.8"] {
            let found = verdict(&ours, &ours, name, NOW).expect_err(name);
            let is_name = matches!(
                found,
                rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                )
            );
            assert!(is_name, "{name}: {found}");
        }
        let end = NOW + 90 * DAY;
        assert_eq!(ours.end, end);
        for (time, is_good) in
            [(NOW - EARLIER - 1, false), (NOW - EARLIER, true), (end, true), (end + 1, false)]
        {
            assert_eq!(verdict(&ours, &ours, "localhost", time).is_ok(), is_good, "{time}");
        }
        let other = made(&["localhost"], 90).expect("another");
        assert!(verdict(&ours, &other, "localhost", NOW).is_err(), "another certificate");
    }

    /// The number of a certificate has 20 bytes at most, RFC 5280 section 4.1.2.2.
    #[test]
    fn the_number_is_not_too_long() {
        for _ in 0..32 {
            let made = made(&["localhost"], 90).expect("a certificate");
            for certificate in [&made.certificate, &made.authority] {
                let (_, certificate, _) = item(certificate).expect("an item");
                let (_, signed, _) = item(certificate).expect("an item");
                let (_, _, rest) = item(signed).expect("the version");
                let (tag, number, _) = item(rest).expect("the number");
                assert!(tag == INTEGER && number.len() <= 20 && number[0] < 0x80, "{number:02x?}");
            }
        }
    }

    /// Whoever stole `key.pem` cannot make a certificate that the clients trust,
    /// for another host or for a later time.
    #[test]
    fn its_key_cannot_vouch_for_another_certificate() {
        for key_type in KEY_TYPES {
            stolen_key(key_type);
        }
    }

    fn stolen_key(key_type: KeyType) {
        let ours = made_with(key_type, &["log.example"], 90).expect("a certificate");
        let thief = SigningKey::generate(KeyType::P256).expect("a key");
        let thief = Party { name: name_of("thief", &thief), key: &thief };
        let validity = der(SEQUENCE, &[&time(NOW), &time(NOW + 10_000 * DAY)]);
        let (_, authority, _) = item(&ours.authority).expect("an item");
        let (_, mut field, _) = item(authority).expect("an item");
        for _ in 0..3 {
            field = item(field).expect("an item").2;
        }
        let len = field.len() - item(field).expect("a name").2.len();
        let issuers = [name_of("scitt-server", &ours.key), field[..len].to_vec()];
        for name in ["log.example", "other.example", "192.0.2.1"] {
            let names = subject_alt_name(&[name.to_owned()]).expect("a name");
            let names = extension(SUBJECT_ALT_NAME, false, &names);
            for issuer in &issuers {
                let issuer = Party { name: issuer.clone(), key: &ours.key };
                let forged = sign(&issuer, &thief, &validity, std::slice::from_ref(&names));
                let forged = forged.expect("a certificate");
                let chain = [forged.as_slice(), &ours.certificate, &ours.authority];
                assert!(verdict_on(&chain, &ours, name, NOW).is_err(), "{name}");
            }
        }
        let chain = [ours.certificate.as_slice(), &ours.authority];
        assert_eq!(verdict_on(&chain, &ours, "log.example", NOW), Ok(()));
    }

    /// A key for ML-DSA is not enough: whoever vouches for it has to have one too.
    #[test]
    fn a_classical_signature_above_it_is_refused_on_demand() {
        let ours = made_with(KeyType::MlDsa65, &["log.example"], 90).expect("a certificate");
        let old = made(&["log.example"], 90).expect("a certificate");
        let key = SigningKey::generate(KeyType::P256).expect("a key");
        let validity = der(SEQUENCE, &[&time(NOW - DAY), &time(NOW + DAY)]);
        let party = Party { name: name_of("scitt-server", &key), key: &key };
        let root = extension(BASIC_CONSTRAINTS, true, &der(SEQUENCE, &[TRUE]));
        let authority = sign(&party, &party, &validity, &[root]).expect("a certificate");
        let names = subject_alt_name(&["log.example".to_owned()]).expect("a name");
        let names = extension(SUBJECT_ALT_NAME, false, &names);
        let subject = Party { name: name_of("log", &ours.key), key: &ours.key };
        let mixed = sign(&party, &subject, &validity, &[names]).expect("a certificate");
        for (certificate, authority, is_strict_enough) in [
            (&ours.certificate, &ours.authority, true),
            (&old.certificate, &old.authority, false),
            (&mixed, &authority, false),
        ] {
            let verdict = |only| checked(&[certificate], authority, "log.example", NOW, only);
            assert_eq!(verdict(false), Ok(()));
            assert_eq!(verdict(true).is_ok(), is_strict_enough);
        }
    }

    #[test]
    fn the_operator_reads_who_signed_and_how() {
        for (key_type, is_ml_dsa) in [
            (KeyType::P256, false),
            (KeyType::MlDsa44, true),
            (KeyType::MlDsa65, true),
            (KeyType::MlDsa87, true),
        ] {
            let made = made_with(key_type, &["localhost"], 90).expect("a certificate");
            assert_eq!(is_ml_dsa_signed(&made.certificate), is_ml_dsa);
            let (issuer, subject) = issuer_and_subject(&made.certificate).expect("two names");
            assert_ne!(issuer, subject);
            assert!(issuer.text.starts_with("\"scitt-server ca "), "{}", issuer.text);
            let itself = Some((issuer.clone(), issuer));
            assert_eq!(issuer_and_subject(&made.authority), itself, "it signed itself");
        }
        let key = SigningKey::generate(KeyType::P256).expect("a key");
        let party = Party { name: name("a\x1b[2J\nb"), key: &key };
        let validity = der(SEQUENCE, &[&time(NOW), &time(NOW + DAY)]);
        let odd = sign(&party, &party, &validity, &[]).expect("a certificate");
        let text = issuer_and_subject(&odd).expect("two names").0.text;
        assert!(!text.contains(char::is_control), "{text:?}");
        for bytes in [&b""[..], b"\x30", b"\x30\x84\xff\xff\xff\xff", &[0x30; 40]] {
            assert!(
                issuer_and_subject(bytes).is_none() && !is_ml_dsa_signed(bytes),
                "{bytes:02x?}"
            );
        }
    }

    #[test]
    fn the_operator_hears_of_the_end_two_weeks_before() {
        for year in [2026, 2051] {
            let now = seconds(GENERALIZED_TIME, format!("{year}1223120000Z").as_bytes());
            let now = now.expect("a time");
            let names = ["localhost".to_owned()];
            let end = made_at(KeyType::P256, &names, now, 30)
                .ok()
                .and_then(|made| end_of(&made.certificate));
            let end = end.expect("an end");
            assert_eq!(end, now + 30 * DAY);
            assert_eq!(warning(Path::new("a.pem"), end, end - NOTICE - 1), None);
            let soon = warning(Path::new("a.pem"), end, end - NOTICE).expect("a warning");
            assert!(soon.contains("ENDS") && soon.contains("-01-22, for 14 more days"), "{soon}");
            assert!(
                warning(Path::new("a.pem"), end, end)
                    .expect("a warning")
                    .contains("for 0 more days")
            );
            assert!(
                warning(Path::new("a.pem"), end, end + 1)
                    .expect("a warning")
                    .contains("CERTIFICATE EXPIRED: ")
            );
        }
        for bytes in [&b""[..], b"\x30", b"\x30\x84\xff\xff\xff\xff", &[0x30; 40]] {
            assert_eq!(end_of(bytes), None, "{bytes:02x?}");
        }
        for wrong in ["2612231200Z", "261323120000Z", "261200120000Z", "26122312000aZ", ""] {
            assert_eq!(seconds(UTC_TIME, wrong.as_bytes()), None, "{wrong}");
        }
        assert_eq!(seconds(UTC_TIME, b"700101000000Z"), Some(0));
        assert_eq!(seconds(UTC_TIME, b"691231235959Z"), None, "before 1970");
    }

    #[test]
    fn wrong_names_and_times_are_refused() {
        for name in [
            "",
            "https://log.example",
            "log.example:8443",
            "log.example/1",
            "log example",
            "*.log.example",
            "log.example.",
            "[::1]",
        ] {
            assert!(made(&["localhost", name], 90).is_err(), "{name:?}");
        }
        assert!(made(&[], 90).is_err(), "no name");
        for (days, is_good) in [(0, false), (1, true), (397, true), (398, false)] {
            assert_eq!(made(&["localhost"], days).is_ok(), is_good, "{days} days");
        }
    }

    #[test]
    fn dates_are_those_of_the_calendar() {
        for (days, expected) in [
            (0, (1970, 1, 1)),
            (59, (1970, 3, 1)),
            (11_016, (2000, 2, 29)),
            (20_810, (2026, 12, 23)),
            (29_219, (2049, 12, 31)),
            (29_220, (2050, 1, 1)),
            (47_540, (2100, 2, 28)),
            (47_541, (2100, 3, 1)),
        ] {
            assert_eq!(date(days), expected, "{days}");
            let (year, month, day) = expected;
            let text = format!("{year:04}{month:02}{day:02}000000Z");
            assert_eq!(seconds(GENERALIZED_TIME, text.as_bytes()), Some(days * DAY), "{text}");
        }
        assert_eq!(time(NOW), der(23, &[b"261223120000Z"]));
        assert_eq!(time(29_220 * DAY), der(24, &[b"20500101000000Z"]));
    }

    #[test]
    fn lengths_are_in_their_shortest_form() {
        for (len, head) in [
            (0, &[4, 0][..]),
            (127, &[4, 127]),
            (128, &[4, 0x81, 128]),
            (255, &[4, 0x81, 255]),
            (256, &[4, 0x82, 1, 0]),
            (65_536, &[4, 0x83, 1, 0, 0]),
        ] {
            let item = der(OCTETS, &[&vec![0; len]]);
            assert_eq!(item[..head.len()], *head, "{len}");
            assert_eq!(item.len(), head.len() + len, "{len}");
        }
        assert_eq!(number(&[0, 0, 0x80]), [2, 2, 0, 0x80]);
        assert_eq!(number(&[0, 0x7f]), [2, 1, 0x7f]);
        assert_eq!(number(&[0, 0]), [2, 1, 0]);
    }
}
