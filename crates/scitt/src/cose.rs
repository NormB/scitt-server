// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What statements and receipts have in common: `COSE_Sign1`, RFC 9052
//! section 4.2.

use crate::cbor::{self, Label, Map, Value};
use crate::key::{Algorithm, PublicKey};
use crate::{Category, Error};

pub(crate) const ALG: i64 = 1;
pub(crate) const CRIT: i64 = 2;
pub(crate) const CONTENT_TYPE: i64 = 3;
pub(crate) const KID: i64 = 4;
pub(crate) const CWT_CLAIMS: i64 = cbor::CWT_CLAIMS;
pub(crate) const TYP: i64 = 16;
pub(crate) const X5CHAIN: i64 = 33;
pub(crate) const X5T: i64 = 34;
pub(crate) const PAYLOAD_HASH_ALG: i64 = 258;
pub(crate) const PREIMAGE_CONTENT_TYPE: i64 = 259;
pub(crate) const PAYLOAD_LOCATION: i64 = 260;
pub(crate) const RECEIPTS: i64 = 394;
/// The kind of tree of a receipt, `vds`.
pub(crate) const VDS: i64 = 395;
/// The proofs of a receipt, `vdp`.
pub(crate) const VDP: i64 = 396;

/// The CBOR tag of a `COSE_Sign1`.
const TAG: u64 = 18;

pub(crate) const fn header(rule: &'static str) -> Error {
    Error::new(Category::Header, rule)
}

/// A `COSE_Sign1` whose general rules hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sign1 {
    /// The protected header as it was received: what the signature covers.
    pub(crate) protected_bytes: Vec<u8>,
    pub(crate) protected: Map,
    pub(crate) unprotected: Map,
    pub(crate) payload: Option<Vec<u8>>,
    pub(crate) signature: Vec<u8>,
    pub(crate) alg: i64,
    /// Whether a tag was around the claim `iat`. Only [`read_tagged_time`]
    /// takes one.
    ///
    /// [`read_tagged_time`]: Self::read_tagged_time
    pub(crate) tagged_time: bool,
}

impl Sign1 {
    /// Reads a message of at most `max_len` bytes. `understood` are the
    /// labels that `crit` may name.
    pub(crate) fn read(bytes: &[u8], max_len: usize, understood: &[i64]) -> Result<Self, Error> {
        let untagged = |header: &[u8]| cbor::read(header).map(|header| (header, false));
        Self::read_with(bytes, max_len, understood, untagged)
    }

    /// [`read`](Self::read), and also a message whose claim `iat` is in a tag.
    pub(crate) fn read_tagged_time(
        bytes: &[u8],
        max_len: usize,
        understood: &[i64],
    ) -> Result<Self, Error> {
        Self::read_with(bytes, max_len, understood, cbor::read_header)
    }

    fn read_with(
        bytes: &[u8],
        max_len: usize,
        understood: &[i64],
        read_header: impl Fn(&[u8]) -> Result<(Value, bool), Error>,
    ) -> Result<Self, Error> {
        if bytes.len() > max_len {
            return Err(Error::new(Category::Limit, "the message is too long"));
        }
        let Value::Array(parts) = cbor::read_tagged(bytes, TAG)? else {
            return Err(header("a COSE_Sign1 is an array"));
        };
        let Ok([protected, unprotected, payload, signature]) = <[Value; 4]>::try_from(parts) else {
            return Err(header("a COSE_Sign1 has four parts"));
        };
        let Value::Bytes(protected_bytes) = protected else {
            return Err(header("the protected header is not a byte string"));
        };
        let Value::Map(unprotected) = unprotected else {
            return Err(header("the unprotected header is not a map"));
        };
        let payload = match payload {
            Value::Bytes(payload) => Some(payload),
            Value::Null => None,
            _ => return Err(header("the payload is not a byte string or null")),
        };
        let Value::Bytes(signature) = signature else {
            return Err(header("the signature is not a byte string"));
        };
        let (protected, tagged_time) = if protected_bytes.is_empty() {
            (Map::default(), false)
        } else {
            match read_header(&protected_bytes)? {
                (Value::Map(protected), tagged_time) => (protected, tagged_time),
                _ => return Err(header("the protected header is not a map")),
            }
        };
        if protected.shares_label_with(&unprotected) {
            return Err(header("a label is in both headers"));
        }
        let Some(Value::Int(alg)) = protected.get(ALG) else {
            return Err(header("the protected header has no integer alg"));
        };
        let alg = *alg;
        check_crit(&protected, &unprotected, understood)?;
        Ok(Self { protected_bytes, protected, unprotected, payload, signature, alg, tagged_time })
    }

    /// Checks the signature over `payload`, and returns its algorithm.
    pub(crate) fn verify(&self, key: &PublicKey, payload: &[u8]) -> Result<Algorithm, Error> {
        let algorithm = self.algorithm()?;
        key.verify(algorithm, &to_be_signed(&self.protected_bytes, payload), &self.signature)?;
        Ok(algorithm)
    }

    /// The `kid` in the protected header.
    pub(crate) fn key_id(&self) -> Option<&[u8]> {
        match self.protected.get(KID) {
            Some(Value::Bytes(id)) => Some(id),
            _ => None,
        }
    }

    pub(crate) fn algorithm(&self) -> Result<Algorithm, Error> {
        Algorithm::from_number(self.alg)
            .ok_or(Error::new(Category::Unsupported, "the signature algorithm is not supported"))
    }
}

/// The rules of `crit`, RFC 9052 section 3.1.
fn check_crit(protected: &Map, unprotected: &Map, understood: &[i64]) -> Result<(), Error> {
    let critical = |rule| Error::new(Category::Critical, rule);
    if unprotected.get(CRIT).is_some() {
        return Err(critical("crit is not in the protected header"));
    }
    let labels = match protected.get(CRIT) {
        None => return Ok(()),
        Some(Value::Array(labels)) if !labels.is_empty() => labels,
        Some(_) => return Err(critical("crit is not an array with labels")),
    };
    // More labels than are understood: one of them is not, or is there twice.
    if labels.len() > understood.len() {
        return Err(critical("crit names a header that is not understood"));
    }
    for label in labels {
        match label {
            Value::Int(label) if understood.contains(label) => {
                if protected.get(*label).is_none() {
                    return Err(critical("crit names a header that is not there"));
                }
            }
            _ => return Err(critical("crit names a header that is not understood")),
        }
    }
    Ok(())
}

/// The bytes that a signature covers: `Sig_structure` of RFC 9052 section
/// 4.4, without external data.
pub(crate) fn to_be_signed(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protected.len() + payload.len() + 32);
    out.extend_from_slice(b"\x84\x6aSignature1");
    cbor::write_bytes(&mut out, protected);
    cbor::write_bytes(&mut out, b"");
    cbor::write_bytes(&mut out, payload);
    out
}

/// The encoding of a `COSE_Sign1` from its parts.
pub(crate) fn encode(
    protected: &[u8],
    unprotected: &Value,
    payload: Option<&[u8]>,
    signature: &[u8],
) -> Vec<u8> {
    let payload_len = payload.map_or(0, <[u8]>::len);
    let mut out = Vec::with_capacity(protected.len() + payload_len + signature.len() + 32);
    cbor::write_head(&mut out, 6, TAG);
    cbor::write_head(&mut out, 4, 4);
    cbor::write_bytes(&mut out, protected);
    unprotected.write(&mut out);
    match payload {
        Some(payload) => cbor::write_bytes(&mut out, payload),
        None => Value::Null.write(&mut out),
    }
    cbor::write_bytes(&mut out, signature);
    out
}

/// The labels of `map` as integers; `None` for a text.
pub(crate) fn numbers(map: &Map) -> impl Iterator<Item = Option<i64>> {
    map.iter().map(|(label, _)| match label {
        Label::Int(number) => Some(*number),
        Label::Text(_) => None,
    })
}
