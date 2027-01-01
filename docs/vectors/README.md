# Test vectors

Expected results for [the specification](../spec.md). `generate.py` writes
them from the text alone and shares no code with the crates. CI should run it
and fail if a file changes.

Byte strings are hexadecimal. The keys are test keys: never use them.

| File | Contents |
|---|---|
| `keys.json` | Every key the other files name. Private keys (Ed25519 seed, P-256 scalar), public COSE keys, thumbprints |
| `statement.json` | `accept`: bytes, signed bytes, registered form, entry, leaf, verdict of the hash-only profile. `reject`: bytes and error category. `accept_cose_level`: refused at the SCITT level, read at the COSE level |
| `tree.json` | Roots, inclusion and consistency proofs, tile paths |
| `list.json` | Lists of files: their tree, proofs and removed lines, and what to refuse. `reject_lists` has the wrong line |
| `rsa.json` | Statements with RSA: `accept` and `reject` as in `statement.json` |
| `refusals.json` | Inputs that are easy to accept by mistake: statements and receipts, each with its key and category. `statements_accept`: valid ones close to them |
| `receipt.json` | `accept`: receipt, root, stated size and index. `reject`: receipt and error category |
| `ccf.json` | Receipts with the tree of scitt-ccf-ledger, `accept` and `reject` |
| `checkpoint.json` | Checkpoints, cosignatures, a witness policy, a witness request, a proof file |
| `witness.json` | Requests to a witness and its answers, one after the other |
| `service.json` | Policy and `keys` statements as JSON text, to accept or to refuse. `<name>` stands for a key of `keys.json` |
| `certificates.json` | Statements with certificates, each with the certificates that are trusted, the rules, the time and the verdict. `<name>` stands for a certificate of the same file. OpenSSL makes it: `certificates.py`, not `generate.py` |
| `client.json`, `client-algorithm.json` | Runs of the client: events in, actions out. The second file asks for a receipt of a given algorithm |

ECDSA signatures here use the nonce of RFC 6979. A signer with a random nonce
gives other bytes, as does PS256 with a random salt; compare `to_be_signed` and check the signature instead.
