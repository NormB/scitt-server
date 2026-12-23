// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! CBOR as RFC 8949 allows it. The library `scitt` reads a stricter form, and a
//! service that writes another one breaks no requirement.

use ciborium::Value;

/// The members of a map, in their order.
pub(crate) type Map = [(Value, Value)];

/// The one item that `bytes` are.
pub(crate) fn read(mut bytes: &[u8]) -> Result<Value, String> {
    let value = ciborium::from_reader(&mut bytes).map_err(|error| match error {
        ciborium::de::Error::Io(_) => "it ends too early".to_owned(),
        other => other.to_string(),
    })?;
    if bytes.is_empty() { Ok(value) } else { Err("there is more after the first item".to_owned()) }
}

pub(crate) fn write(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    // Writing to a vector does not fail.
    let _ = ciborium::into_writer(value, &mut bytes);
    bytes
}

pub(crate) fn get(map: &Map, label: i64) -> Option<&Value> {
    let label = Value::from(label);
    map.iter().find(|(name, _)| *name == label).map(|(_, value)| value)
}

/// The integer that `value` is, if it fits.
pub(crate) fn int(value: &Value) -> Option<i64> {
    value.as_integer().and_then(|number| i64::try_from(number).ok())
}

/// The four parts of a `COSE_Sign1` (RFC 9052 section 4.2).
#[derive(Debug, Clone)]
pub(crate) struct Sign1 {
    pub(crate) protected: Vec<u8>,
    pub(crate) unprotected: Vec<(Value, Value)>,
    /// `None` if it is kept apart.
    pub(crate) payload: Option<Vec<u8>>,
    pub(crate) signature: Vec<u8>,
}

impl Sign1 {
    /// Reads one with its tag, 18.
    pub(crate) fn read(bytes: &[u8]) -> Result<Self, String> {
        let value = read(bytes).map_err(|error| format!("it is not CBOR: {error}"))?;
        let Value::Tag(18, value) = value else {
            return Err("it has not the tag 18 of a COSE_Sign1".to_owned());
        };
        let parts = value.into_array().unwrap_or_default();
        let Ok([protected, unprotected, payload, signature]) = <[Value; 4]>::try_from(parts) else {
            return Err("the tag 18 is not around an array of four".to_owned());
        };
        let payload = match payload {
            Value::Null => None,
            Value::Bytes(payload) => Some(payload),
            _ => return Err("its payload is neither a byte string nor null".to_owned()),
        };
        match (protected, unprotected, signature) {
            (Value::Bytes(protected), Value::Map(unprotected), Value::Bytes(signature)) => {
                Ok(Self { protected, unprotected, payload, signature })
            }
            _ => Err("one of its headers or its signature has the wrong type".to_owned()),
        }
    }

    /// The members of the protected header.
    pub(crate) fn header(&self) -> Result<Vec<(Value, Value)>, String> {
        if self.protected.is_empty() {
            return Ok(Vec::new());
        }
        let header = read(&self.protected).map_err(|error| format!("protected header: {error}"))?;
        header.into_map().map_err(|_| "the protected header is not a map".to_owned())
    }

    pub(crate) fn write(&self) -> Vec<u8> {
        let payload = self.payload.clone().map_or(Value::Null, Value::Bytes);
        write(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(self.protected.clone()),
                Value::Map(self.unprotected.clone()),
                payload,
                Value::Bytes(self.signature.clone()),
            ])),
        ))
    }

    /// What is signed (RFC 9052 section 4.4).
    pub(crate) fn to_be_signed(&self) -> Vec<u8> {
        write(&Value::Array(vec![
            Value::from("Signature1"),
            Value::Bytes(self.protected.clone()),
            Value::Bytes(Vec::new()),
            Value::Bytes(self.payload.clone().unwrap_or_default()),
        ]))
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(2 * bytes.len()), |mut out, byte| {
        // Writing to a string does not fail.
        let _ = write!(out, "{byte:02x}");
        out
    })
}
