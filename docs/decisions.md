# Open decisions

State: 22 December 2026. Nothing here is decided. Each entry gives the
options, a recommendation, and what a change costs later. Reasons and sources
are in [design.md](design.md).

| # | Decision | Recommendation | Cost to change later | Needed for |
|---|---|---|---|---|
| **D1** | Build or join | Build the library, then decide on the server | Low until stage 2 | Now |
| **D2** | What one log entry is | SHA-256 of the statement | **Impossible** in a running log | Now |
| **D3** | What may be logged | Hash envelopes only, by default | Loosening: low. Tightening: old entries stay | Now |
| **D4** | Storage, tiles, witnesses | One SQLite file; C2SP formats | Storage: medium. Formats: high | Now |
| D5 | Receipt algorithm | ES256 (-7) by default, Ed25519 (-19) as a choice | Low | Stage 2 |
| **D6** | Who runs the first service, and priority | The owner, privately; no public instance before stage 3 | A public promise is hard to take back | Now |
| D7 | Removal of a statement body | Possible, off unless the policy says so | High: must be announced from entry 0 | Stage 2 |
| D8 | sipnab's statement | Hash envelope over a salted record | Low now, higher once statements are logged | Stage 1 |
| D9 | What vcon-server registers | Its server checkpoint | Low | Stage 2 |
| D10 | CBOR and COSE library | `coset`, hidden behind our own types | Low while hidden | Stage 1 |
| D11 | Who may write | Issuers listed in the policy | Low: a new policy | Stage 2 |
| D12 | Policy format and signer | JSON, signed by an offline operator key | Medium: old formats must stay readable | Stage 2 |
| D13 | Receipt before or after witnesses | Before; "after" as a setting | Low | Stage 2 |
| D14 | Library limits | No input or output, Rust 1.85 | High after 1.0 | Stage 1 |
| D15 | Name | Keep `scitt-server`; search the trademark registers | Rises with every user | Before opening the repository |
| D16 | Outside review | One, before "experimental" is dropped | - | Ask for quotes in stage 2 |

Bold numbers are the five to take first.

## D1. Build, or join an existing project

| Option | For | Against |
|---|---|---|
| a. Build library and server | Exactly the properties wanted | A third product for one maintainer |
| **b. Build the library, decide on the server after it** | Useful with any service; replaces code in sipnab; small | The main gap, an easy server, stays open for now |
| c. Contribute to scittles or capsule-anchor | Users and code exist | Both are Python; the tree entry of scittles would have to change, which breaks its logs; capsule-anchor is built around one application and PostgreSQL |
| d. Run scitt-ccf-ledger | Most mature; tied to the standard's authors | Hardware and operation do not fit "anyone can host" |

**Recommendation:** b. Whether the other projects want contributions was not
asked; nobody was contacted.
**Cost later:** moving from b to c or d costs only the server not built.

## D2. What one log entry is

| Option | For | Against |
|---|---|---|
| a. The statement bytes | Plainest reading of RFC 9942 | A body can never be removed; at most 65,535 bytes in the tile format |
| **b. SHA-256 of the statement** | The scitt-cose vectors do this; same digest as in the CCF profile; equals the entry identifier; bodies can be removed | Auditors fetch bodies separately; must be documented for verifiers |
| c. SHA-256 of the signed bytes, without signature | Second signature forms and re-signing do not make a new entry | The tree does not prove which signature was logged |

**Recommendation:** b, after asking the SCITT working group how others read
the RFC. The owner would have to ask; it is a public post.
**Cost later:** none possible for an existing log. A new rule needs a new log,
and every verifier must know both.

## D3. What may be logged

| Option | For | Against |
|---|---|---|
| **a. Hash envelopes only; the operator can open single headers or types in the policy** | The privacy promise is checked by the program | Refuses statements other tools make today, sipnab's included |
| b. Everything, with a size limit | Best compatibility | Content and personal data will be logged for ever |
| c. Take everything, log hashes, discard payloads | Compatible and small | The service sees content; the logged signature can no longer be checked |

**Recommendation:** a.
**Cost later:** opening is a policy change. Closing does not remove what is
already in the log.

## D4. Storage, tiles and witnesses

| Question | Options | Recommendation |
|---|---|---|
| Where the log lives | **SQLite**; tile files; own append-only file | SQLite: one transaction, one file |
| How others read it | **C2SP tiles**; own interface; none | Tiles: other tools can follow the log |
| How a fork is found | **C2SP witnesses**; registering checkpoints in another SCITT service; nothing | C2SP: working software and a network in preparation. The second can be added; capsule-anchor offers it |

**Cost later:** storage can be changed by export and import, checked by the
root hash. The published formats are used by witnesses and followers; changing
them means a successor log.

## D5. Receipt algorithm

| Option | For | Against |
|---|---|---|
| **a. ES256, number -7** | In the RFC examples; the scitt-cose verifiers accept it; wide hardware support | RFC 9864 marks the number as deprecated |
| b. ESP256, number -9 (same mathematics) | The preferred number | Verifier support not checked |
| c. Ed25519, number -19 | Simple; preferred number; capsule-anchor uses it | Less common in hardware keys |
| d. ML-DSA-65 | Safe against quantum computers | Receipts of 4 KB; few verifiers |

**Recommendation:** a by default, c as a choice at setup. Move to b when the
common verifiers accept it, and offer d as an additional receipt.
**Cost later:** low. A new key and a fresh receipt; old receipts stay valid.

## D6. Who runs the first service, and what waits for it

| Option | For | Against |
|---|---|---|
| **a. The owner, privately, marked experimental** | Real use, no promise to anyone | A log that only its owner uses proves little |
| b. A public instance early | Users can try it | A promise for years, abuse, data protection duties |
| c. Only software, no instance | Least work | Nobody sees it work |

**Recommendation:** a until stage 3 ends, then decide on b. Of the owner's
three projects, vcon-server's 2027 plan goes first; stage 1 must be ready
before its SCITT work planned for June 2027.
**Cost later:** a public log cannot be switched off without hurting its users.

## D7. Removal of a statement body

| Option | For | Against |
|---|---|---|
| a. Never | Meets RFC 9943 fully | No answer to a justified erasure request |
| **b. Only if the policy announced it; logged; the digest stays** | An answer exists; all proofs still verify | The removed entry cannot be audited again, which section 5.1.1.2 requires |
| c. Automatic after some years | Limits storage | Turns an exception into a rule |

**Recommendation:** b, off by default. Get legal advice before the first
public instance.
**Cost later:** high. Announcing it afterwards breaks a promise made to
earlier issuers. It also needs D2 option b.

## D8. sipnab's statement

Today: JSON payload with event, vCon identifier, hash, time and the store's
URL; `sub` is the vCon's UUID; RS256 or ES256.

| Option | For | Against |
|---|---|---|
| a. Keep it, and open the policy for it | No work | Identifiers and URLs in a permanent log |
| **b. Hash envelope over that JSON plus a 128-bit random salt; JSON kept beside the container** | Meets the default policy; erasing the JSON cuts the link | A verifier needs the JSON too |

**Recommendation:** b. Also replace the UUID in `sub` by a random name kept
in the same JSON, unless others must find all events of a vCon by it.
**Cost later:** low now. Agree on one form with vcon-server first.

## D9. What vcon-server registers

| Option | For | Against |
|---|---|---|
| **a. The hash of each server checkpoint** | One statement covers all tenants and records | A proof for one record needs vcon-server's own proof as well |
| b. A statement per vCon at ingest, redaction and purge, as its roadmap now says | Direct proof for each | As many entries as vCons; more data about conversations leaves the server |

**Recommendation:** a, with b as an option per tenant. The roadmap text would
have to change.
**Cost later:** low; both can run side by side.

## D10. CBOR and COSE library

| Option | For | Against |
|---|---|---|
| **a. `coset` on `ciborium`** | Maintained types for COSE; permissive licence | `ciborium` had its last release in January 2024 |
| b. `minicbor` and our own COSE types | Active; small | More code of ours; licence BlueOak-1.0.0 must be allowed in the licence check |
| c. Our own, extended from sipnab's writer | No dependency | A parser for hostile input is the wrong thing to write oneself |

**Recommendation:** a, never visible in our public types. Whatever the parser,
the statement is encoded again and compared byte by byte.
**Cost later:** low while it stays hidden.

## D11. Who may write

| Option | For | Against |
|---|---|---|
| **a. Issuers listed in the policy** | The decision can be repeated by an auditor | The operator must add each issuer |
| b. Anyone with a valid signature | Open | Spam for ever; `iss` means nothing |
| c. OpenID Connect | Easy for people | Needs the network and cannot be repeated years later |

**Recommendation:** a. Access tokens only for rate limits.
**Cost later:** low: a new policy statement.

## D12. Policy format and signer

| Question | Options | Recommendation |
|---|---|---|
| Format | **Fixed JSON fields**; a policy language such as Rego or JavaScript, as scitt-ccf-ledger has | Fixed fields: an auditor can check them without running a program |
| Signer | **Offline operator key**; the service's key; several people | Offline key. Several signers when there is more than one operator |

**Cost later:** medium. A policy version field makes additions easy, but every
old version must stay readable for as long as the log.

## D13. Receipt before or after witnesses

| Option | For | Against |
|---|---|---|
| **a. At once; cosigned receipt on a later request** | Fast; works when witnesses are down | A client that never asks again has the weaker proof |
| b. Only after the quorum | Every receipt can be backed by witnesses | Slower; witnesses can stop the service |

**Recommendation:** a, b as a setting (SCRAPI's 202 covers it). Our clients
ask again.
**Cost later:** low.

## D14. Limits of the library

| Question | Options | Recommendation |
|---|---|---|
| Input and output | **None**; blocking client; asynchronous client | None: sipnab blocks, vcon-server is asynchronous |
| Minimum Rust | **1.85**; 1.99 as in both projects | 1.85, checked in CI; raising it later is easy |
| Cryptography | **`aws-lc-rs` only**; several backends | One. Both projects use it |

**Cost later:** high after 1.0 for the first row, low for the others.

## D15. Name

| Option | For | Against |
|---|---|---|
| **a. Keep `scitt-server`; library `scitt`** | Says what it is; both free on crates.io on 22 December 2026 | Sounds official; "SCITT" is an IETF working group's name |
| b. A name of its own | No confusion; can be protected | The domain is already registered; needs explaining |

**Recommendation:** a, with "independent, not an IETF product" on every front
page, after a search in the trademark registers, which has **not** been done.
crates.io gives names to whoever publishes first, so `scitt` can be lost
before stage 1 ends. Publishing an empty crate to hold it is not recommended.
**Cost later:** rises with every link and package.

## D16. Outside review

| Option | For | Against |
|---|---|---|
| **a. Review of design and code of statement, receipt, tree, restore and rotation, in stage 3** | One review of finished work | Late for basic mistakes |
| b. Design now, code later | Finds mistakes before the entry rule is fixed | Two reviews |
| c. None | Free | The service asks for trust and has not earned it |

**Recommendation:** a, plus a free early check: the working group question in
D2. vcon-server plans its own review for September 2027; asking for both at
once may save money. No price was asked for.
