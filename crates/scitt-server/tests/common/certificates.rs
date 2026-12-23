// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! docs/vectors/certificates.json. The unit tests of `roots.rs` use it too.

use scitt::certificate::TrustAnchor;
use serde_json::Value;

pub struct Vectors(Value);

impl Vectors {
    pub fn load() -> Self {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vectors/certificates.json");
        let text = std::fs::read_to_string(path).expect("the vectors");
        Self(serde_json::from_str(&text).expect("JSON"))
    }

    pub fn cases(&self) -> &[Value] {
        self.0["cases"].as_array().expect("the cases")
    }

    pub fn certificate(&self, name: &str) -> Vec<u8> {
        hex::decode(self.0["certificates"][name].as_str().expect(name)).expect("hexadecimal")
    }

    pub fn root(&self, name: &str) -> TrustAnchor {
        TrustAnchor::from_der(&self.certificate(name)).expect(name)
    }

    /// The statement of a case, with its certificates put in.
    pub fn statement(&self, name: &str) -> Vec<u8> {
        let case = self.cases().iter().find(|case| case["name"] == name).expect(name);
        let mut text = String::new();
        for part in case["statement"].as_str().expect("a statement").split('<') {
            let (name, rest) = part.split_once('>').unwrap_or(("", part));
            text.push_str(self.0["certificates"][name].as_str().unwrap_or_default());
            text.push_str(rest);
        }
        hex::decode(text).expect("hexadecimal")
    }
}
