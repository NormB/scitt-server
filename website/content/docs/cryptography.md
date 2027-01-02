+++
title = "Cryptography"
description = "The standards in use, AWS-LC or OpenSSL, and what the project does not claim."
weight = 44

[extra]
group = "concepts"
+++

This page is for a review: which algorithm is used where, with its standard, and what the project does not
claim. You do not need it to use the programs.

All of it comes from a cryptographic library. The project has no code of its own
for signatures, hashes or key exchange.

## Where what is used

| Use | Algorithm | Standard |
|---|---|---|
| Tree, entries | SHA-256 | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html) |
| Digest of a file | SHA-256, SHA-384 or SHA-512 | FIPS 180-4, [RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html) |
| Receipts | ML-DSA-65, or ML-DSA-87, and ES256 beside it if the operator wants | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html) |
| Checkpoints, cosignatures of the witness | ML-DSA-44, and Ed25519 beside it if the operator wants | FIPS 204, [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final), [C2SP](https://c2sp.org/tlog-checkpoint) |
| Certificates of issuers | ML-DSA-65 or ML-DSA-87, unless the policy says otherwise for an issuer | FIPS 204, [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html), [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360.html) |
| Key exchange in TLS 1.3 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) |

[Post-quantum](@/docs/post-quantum.md) says what they protect, and how to allow
weaker ones.

## Signatures of statements

| Name | COSE number | Key | Post-quantum |
|---|---|---|---|
| ML-DSA-65 | -49 | 1,952 bytes | Yes |
| ML-DSA-87 | -50 | 2,592 bytes | Yes |
| ES256, ESP256 | -7, -9 | P-256 | No |
| ES384, ESP384 | -35, -51 | P-384 | No |
| Ed25519, EdDSA | -19, -8 | Ed25519 | No |
| PS256, PS384, PS512 | -37, -38, -39 | RSA, 2048 to 8192 bits | No |
| RS256 | -257 | RSA, 2048 to 8192 bits | No |

The library reads all of them. A service takes ML-DSA from every issuer in its
policy, and any other but EdDSA only from an issuer that the policy names for it.
`scitt-client keygen` makes keys for ML-DSA-65, ML-DSA-87 and ES256.

## Two libraries, one verdict

| | AWS-LC | OpenSSL |
|---|---|---|
| Feature when building | `aws-lc`, the default | `openssl`, with the default features off |
| Where it comes from | Built from source into the program | The one of the system, 3.5 or later |
| Security updates | A new build | Those of the system |
| Key exchanges with ML-KEM | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | X25519MLKEM768 |

A build has exactly one, for signatures and for TLS. The same tests run on both,
with the cases of [Wycheproof](https://github.com/C2SP/wycheproof), so that both
give the same answer to the same input.

## What is not claimed

- **Nothing is validated under FIPS 140-3**, or anything else. AWS-LC and OpenSSL
  exist in validated forms too, and using a library does not make a program
  validated.
- **Private keys are not encrypted** in their files. The keys of operators and issuers can
  be [in a device](@/docs/signers.md) instead.

## How the code is held to it

- `unsafe` is forbidden in all crates.
- Everything from outside is read in one strict form and within limits, and each
  parser is fuzzed every night.
- The [test vectors](https://github.com/NormB/scitt-server/tree/main/docs/vectors)
  are written from the specification alone, by a program that shares no code with
  the crates.

## Next

- [Post-quantum](@/docs/post-quantum.md): what these algorithms protect.
- [Threat model](@/docs/threat-model.md): what they do not protect from.
