// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Certificates from any bytes, alone and as a path. A path that is taken is
//! valid at the time it was checked at, and ends at a trusted certificate.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scitt::certificate::{self, CertificatePath, PathRules, TrustAnchor};

const ISSUER: &str = "https://issuer.example";

fuzz_target!(|bytes: &[u8]| {
    let Some((time, bytes)) = bytes.split_first() else { return };
    let time = if time % 2 == 0 { 1_798_000_000 } else { u64::from(*time) << 24 };
    one(bytes);
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = certificate::read_pem(text);
        let _ = text.parse::<certificate::KeyPurpose>();
    }

    let mut path = Vec::new();
    let mut rest = bytes;
    while let Some((len, after)) = rest.split_first_chunk() {
        let len = usize::from(u16::from_be_bytes(*len)).min(after.len());
        let (der, after) = after.split_at(len);
        one(der);
        path.push(der);
        rest = after;
    }
    let Some((last, chain)) = path.split_last() else { return };
    let Ok(anchor) = TrustAnchor::from_der(last) else { return };
    let mut rules = PathRules::default();
    rules.allow_classical = true;
    let anchors = [anchor];
    if let Ok(found) = CertificatePath::check(chain, &anchors, &rules, time) {
        assert!(found.is_valid_at(time), "it was checked at this time");
        assert_eq!(found.certificates().next(), chain.first().copied());
        assert_eq!(found.certificates().next_back(), Some(*last), "it ends there");
        assert_eq!(certificate::key(chain[0]).as_ref(), Ok(found.key()));
        rules.allow_classical = false;
        let strict = CertificatePath::check(chain, &anchors, &rules, time);
        assert_eq!(strict.is_ok(), found.is_post_quantum(), "classical only if allowed");
    }
});

fn one(der: &[u8]) {
    let _ = TrustAnchor::from_der(der);
    let _ = certificate::key(der);
    let _ = certificate::names(der, ISSUER);
    let _ = certificate::is_post_quantum(der);
}
