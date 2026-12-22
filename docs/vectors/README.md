# Test vectors

Expected results for [the specification](../spec.md). `generate.py` writes
them from the text alone and shares no code with the crates. CI should run it
and fail if a file changes.

Byte strings are hexadecimal. The keys are test keys: never use them.

| File | Contents |
|---|---|
| `keys.json` | Private keys (Ed25519 seed, P-256 scalar), public COSE keys, thumbprints |
| `statement.json` | `accept`: bytes, signed bytes, registered form, entry, leaf, verdict of the hash-only profile. `reject`: bytes and error category |
| `tree.json` | Roots, inclusion and consistency proofs, tile paths |
| `receipt.json` | `accept`: receipt, root, stated size and index. `reject`: receipt and error category |

ECDSA signatures here use the nonce of RFC 6979. A signer with a random nonce
gives other bytes; compare `to_be_signed` and check the signature instead.
