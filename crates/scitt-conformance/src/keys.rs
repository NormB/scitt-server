// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What RFC 10103 sections 2.1 and 2.2 ask of the keys of a service, as far as
//! the bytes show it.

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use scitt::Category;
use scitt::client::FetchedKeys;
use scitt::key::PublicKey;

use crate::cbor::{self, hex};

const KTY: i64 = 1;
const KID: i64 = 2;

/// The key types of RFC 9053 section 7, RFC 8230 and RFC 9964.
const OKP: i64 = 1;
const EC2: i64 = 2;
const RSA: i64 = 3;
const SYMMETRIC: i64 = 4;
const AKP: i64 = 7;

/// A COSE key as the service sent it.
#[derive(Debug, Clone)]
pub(crate) struct ServiceKey {
    members: Vec<(Value, Value)>,
    kid: Option<Vec<u8>>,
    /// `None` if this program does not have the type.
    public: Option<PublicKey>,
}

impl ServiceKey {
    /// Reads one COSE key.
    pub(crate) fn read(value: &Value) -> Result<Self, String> {
        let Value::Map(members) = value else { return Err("a key is not a map".to_owned()) };
        let mut labels = HashSet::with_capacity(members.len());
        for (label, _) in members {
            if !labels.insert(cbor::write(label)) {
                return Err(format!("a key has the label {label:?} twice"));
            }
        }
        if !matches!(cbor::get(members, KTY), Some(Value::Integer(_) | Value::Text(_))) {
            return Err("a key has no type (label 1)".to_owned());
        }
        let kid = match cbor::get(members, KID) {
            None => None,
            Some(Value::Bytes(kid)) => Some(kid.clone()),
            Some(_) => return Err("the kid of a key is not a byte string".to_owned()),
        };
        let mut key = Self { members: members.clone(), kid, public: None };
        key.public = key.usable().unwrap_or_default();
        Ok(key)
    }

    fn kty(&self) -> Option<i64> {
        cbor::get(&self.members, KTY).and_then(cbor::int)
    }

    pub(crate) fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    pub(crate) const fn public(&self) -> Option<&PublicKey> {
        self.public.as_ref()
    }

    /// The kid for people.
    pub(crate) fn name(&self) -> String {
        let Some(kid) = self.kid() else { return "the key without a kid".to_owned() };
        as_segment(kid).map_or_else(
            || format!("the key with the kid h'{}'", hex(kid)),
            |text| format!("the key with the kid '{text}'"),
        )
    }

    fn is_private_label(&self, label: &Value) -> bool {
        let Some(label) = cbor::int(label) else { return false };
        match self.kty() {
            Some(OKP | EC2) => label == -4,
            Some(RSA) => (-12..=-3).contains(&label),
            Some(SYMMETRIC) => label == -1,
            Some(AKP) => label == -2,
            _ => false,
        }
    }

    pub(crate) fn is_public(&self) -> bool {
        !self.members.iter().any(|(label, _)| self.is_private_label(label))
    }

    /// The key; `None` for a type that this program does not have.
    pub(crate) fn usable(&self) -> Result<Option<PublicKey>, String> {
        let needed: &[i64] = match self.kty() {
            Some(OKP | RSA) => &[-1, -2],
            Some(EC2) => &[-1, -2, -3],
            Some(AKP) => &[3, -1],
            _ => return Ok(None),
        };
        if let Some(label) = needed.iter().find(|label| cbor::get(&self.members, **label).is_none())
        {
            return Err(format!("it has no member {label}"));
        }
        // The private part is the matter of another check.
        let members = self.members.iter().filter(|(label, _)| !self.is_private_label(label));
        let set = Value::Array(vec![Value::Map(members.cloned().collect())]);
        match FetchedKeys::read(&cbor::write(&set)) {
            Ok(keys) => Ok(keys.into_trusted().pop()),
            // The library reads fewer things than CBOR has.
            Err(error) if error.category() == Category::Encoding => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Whether the kid is the thumbprint of the key; `None` if this program cannot
    /// compute it.
    pub(crate) fn has_thumbprint(&self) -> Option<bool> {
        self.public().map(|key| self.kid() == Some(key.thumbprint().as_slice()))
    }

    /// Whether both are the same key: the type, and what the type defines.
    pub(crate) fn is_same_as(&self, other: &Self) -> bool {
        let material = |key: &Self| {
            let of_type = |label: &Value| cbor::int(label).is_none_or(|n| n == KTY || n < 0);
            let members = key.members.iter().filter(|(label, _)| of_type(label));
            members
                .map(|(label, value)| (cbor::write(label), cbor::write(value)))
                .collect::<HashSet<_>>()
        };
        material(self) == material(other)
    }
}

/// The kid as RFC 10103 section 2.2 always allows it in a URL.
pub(crate) fn encoded(kid: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(kid)
}

/// The kid itself, if a URL can have it as a segment of its path without
/// percent-encoding: the characters `pchar` of RFC 3986 section 3.3.
pub(crate) fn as_segment(kid: &[u8]) -> Option<&str> {
    let kid = std::str::from_utf8(kid).ok()?;
    let safe = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte);
    // The last two are steps in a path, and a client removes them.
    (!kid.is_empty() && kid.bytes().all(safe) && kid != "." && kid != "..").then_some(kid)
}

/// Two keys that one URL names, if there are any.
pub(crate) fn clash(keys: &[ServiceKey]) -> Option<String> {
    let names = |kid: &[u8], other: &[u8]| {
        Some(format!("one URL names the keys {} and {}", hex(kid), hex(other)))
    };
    let mut kids = HashSet::with_capacity(keys.len());
    for kid in keys.iter().filter_map(ServiceKey::kid) {
        if !kids.insert(kid) {
            return names(kid, kid);
        }
    }
    // Only the empty kid is its own base64url form.
    kids.iter().filter(|kid| !kid.is_empty()).find_map(|kid| {
        let other = encoded(kid).into_bytes();
        kids.contains(other.as_slice()).then(|| names(kid, &other)).flatten()
    })
}
