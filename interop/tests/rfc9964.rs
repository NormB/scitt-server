// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The signed examples of RFC 9964, ML-DSA for COSE, appendix A.2.

use scitt::Category;
use scitt::cbor::Value;
use scitt::key::{KeyType, PublicKey};
use scitt::statement::CoseStatement;
use scitt_interop::{read, vectors};

/// The hexadecimal values of a member in the examples, in their order.
fn values(text: &str, member: &str) -> Vec<Vec<u8>> {
    let start = format!("\"{member}\": \"");
    let parts = text.split(&start).skip(1);
    parts
        .map(|part| {
            let value = part.split('"').next().expect("an end");
            // A page break is in the middle of some values.
            let lines = value.lines().map(str::trim);
            let lines = lines.filter(|line| !line.contains("RFC 9964") && !line.contains("[Page"));
            hex::decode(lines.collect::<String>()).expect("hexadecimal")
        })
        .collect()
}

#[test]
fn the_examples_verify_under_their_keys() {
    let text = String::from_utf8(read(&vectors("rfc9964/rfc9964.txt"))).expect("UTF-8");
    let (_, text) = text.rsplit_once("\nA.2.  COSE").expect("the appendix");
    // The member "key" has the private key too, and is refused for that.
    let private = values(text, "key");
    let (keys, statements) = (values(text, "raw_public_key"), values(text, "sign1"));
    assert_eq!((keys.len(), statements.len()), (3, 3), "three examples");
    for key in private {
        let refused = PublicKey::from_cose_key(&key).map_err(|error| error.category());
        assert_eq!(refused, Err(Category::Key), "a private key");
    }
    let types = [(-48, KeyType::MlDsa44), (-49, KeyType::MlDsa65), (-50, KeyType::MlDsa87)];
    for ((number, key_type), (key, statement)) in
        types.into_iter().zip(keys.iter().zip(&statements))
    {
        let key = PublicKey::from_raw(key_type, key).expect("a public key");
        let statement = CoseStatement::read(statement).expect("a COSE_Sign1");
        let kid = statement.protected().get(4);
        let thumbprint = Value::Bytes(key.thumbprint().to_vec());
        assert_eq!(kid, Some(&thumbprint), "{number}: the kid is the thumbprint");
        assert_eq!(statement.algorithm_number(), number, "the algorithm");
        let result = statement.verify(&key).map(|_| ()).map_err(|error| error.category());
        if number == -48 {
            assert_eq!(result, Err(Category::Unsupported), "ML-DSA-44 is for checkpoints only");
        } else {
            assert_eq!(result, Ok(()), "{number}: the signature");
        }
    }
}
