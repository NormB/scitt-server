# Decisions

**Decided** means the project's owner decided it. **Working assumption** means
the recommendation is followed until there is a reason to change it. Each entry
gives the options, the reason, and what a change costs later. More reasons and
the sources are in [design.md](design.md); the exact rules in
[spec.md](spec.md).

| # | Decision | Choice | State | Cost to change later |
|---|---|---|---|---|
| D1 | Build or join | Build: the library first, then the server | Decided, 2026-12-22 | Low until stage 2 |
| D2 | What one log entry is | SHA-256 of the statement | Decided, 2026-12-22 | **Impossible** in a running log |
| D3 | What may be logged | Hash envelopes only, by default | Decided, 2026-12-22 | Loosening: low. Tightening: old entries stay |
| D4 | Storage, tiles, witnesses | SQLite with one writer for each log; C2SP formats. How it grows: D23 | Decided, 2026-12-22 | Storage: medium. Formats: high |
| D5 | Receipt algorithm | ML-DSA-65 (-49), or ML-DSA-87; a classical one only as a second receipt | Decided with D19, 2026-12-22 | Low |
| D6 | Who runs the first service, and priority | The owner, privately; no public instance before stage 3 | Decided, 2026-12-22 | A public promise is hard to take back |
| D7 | Removal of a statement body | Possible, off unless the policy says so from entry 0 on | Decided, 2026-12-23 | High: must be announced from entry 0 |
| D8 | sipnab's statement | Hash envelope over a salted record | Working assumption, 2026-12-22 | Low now, higher once statements are logged |
| D9 | What vcon-server registers | Its server checkpoint | Working assumption, 2026-12-22 | Low |
| D10 | CBOR and COSE library | `ciborium`, hidden behind our own types | Working assumption, 2026-12-22 | Low while hidden |
| D11 | Who may write | Issuers listed in the policy | Working assumption, 2026-12-22 | Low: a new policy |
| D12 | Policy format and signer | JSON, signed by an offline operator key | Working assumption, 2026-12-22 | Medium: old formats must stay readable |
| D13 | Receipt before or after witnesses | Before; "after" as a setting | Working assumption, 2026-12-22 | Low |
| D14 | Library limits | No input or output, Rust 1.85 | Working assumption, 2026-12-22 | High after 1.0 |
| D15 | Name | Keep `scitt-server` | Working assumption, 2026-12-22 | Rises with every user |
| D16 | Outside review | None before 0.1.0. The word "experimental" is dropped without it | Decided, 2026-12-23 | - |
| D17 | Post-quantum signatures, standards, cryptographic library | ML-DSA from the start; NIST algorithms; a library chosen at build | Decided, 2026-12-22; details open | Low for the library, high for formats |
| D18 | Two receipts with different algorithms | `GET /entries/{id}?alg=` for the second one | Decided, 2026-12-22 | Low |
| D19 | Post-quantum required by default | ML-KEM for traffic, ML-DSA for signatures; anything weaker is a named, visible choice | Decided, 2026-12-22 | Loosening: low. Old entries keep their signatures |
| D20 | A key in a KMS, an HSM or a smart card | A program that gets the message and gives the signature | Working assumption, 2026-12-23 | Low: one more option |
| D21 | Certificates of issuers | rustls-webpki for the paths; code signing or a purpose that the policy names; nothing in a statement that is not part of the path | Working assumption, 2026-12-23 | Loosening: low. Tightening: high |
| D22 | Plain HTTP on the same machine | Off without an option that names it, for the service and the client; `cert create` for a first try | Decided, 2026-12-23 | Loosening: low. Tightening: breaking |
| D23 | Size | Many clients, issuers, logs and entries, before one file and one program. More logs with one writer each; finished parts of a log as files | The aim: decided, 2026-12-23. The way: working assumption | Low until the first log has such files |
| D24 | Certificates with ML-DSA in TLS | A second certificate beside the classical one, chosen by what the client offers; an option for clients that demands it | Working assumption, 2026-12-23 | Low: options |

## D1. Build, or join an existing project

*Decided, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. Build, the library first and then the server** | Exactly the properties wanted; the library is useful with any service and replaces code in sipnab | Much work for one maintainer |
| b. Build only the library | Small | The main gap, an easy server, stays open |
| c. Contribute to scittles or capsule-anchor | Users and code exist | Both are Python; the tree entry of scittles would have to change, which breaks its logs; capsule-anchor is built around one application and PostgreSQL |
| d. Run scitt-ccf-ledger | Most mature; tied to the standard's authors | Hardware and operation do not fit "anyone can host" |

**Choice:** a.
**Cost later:** low until the server exists.

## D2. What one log entry is

*Decided, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| a. The statement bytes | Plainest reading of RFC 9942 | A body can never be removed; at most 65,535 bytes in the tile format |
| **b. SHA-256 of the statement** | The scitt-cose vectors do this; same digest as in the CCF profile; equals the entry identifier; bodies can be removed | Auditors fetch bodies separately; must be documented for verifiers |
| c. SHA-256 of the signed bytes, without signature | Second signature forms and re-signing do not make a new entry | The tree does not prove which signature was logged |

**Choice:** b. How others read the RFC is a question for the SCITT working
group, and is open. Since 23 December 2026 that no longer holds anything up: logs
made with 0.1.0 are meant to last, and keep this rule for good. A different answer
of the group would mean new logs. The signed policy of each log names the rule.
**Cost later:** none possible for an existing log. A new rule needs a new log,
and every verifier must know both.

## D3. What may be logged

*Decided, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. Hash envelopes only; the operator can open single headers or types in the policy** | The privacy promise is checked by the program | Refuses statements other tools make today, sipnab's included |
| b. Everything, with a size limit | Best compatibility | Content and personal data will be logged for ever |
| c. Take everything, log hashes, discard payloads | Compatible and small | The service sees content; the logged signature can no longer be checked |

**Choice:** a.
**Cost later:** opening is a policy change. Closing does not remove what is
already in the log.

## D4. Storage, tiles and witnesses

*Decided, 22 December 2026.*

| Question | Options | Recommendation |
|---|---|---|
| Where the log lives | **SQLite**; tile files; own append-only file | SQLite: one transaction, one file |
| How others read it | **C2SP tiles**; own interface; none | Tiles: other tools can follow the log |
| How a fork is found | **C2SP witnesses**; registering checkpoints in another SCITT service; nothing | C2SP: working software and a network in preparation. The second can be added; capsule-anchor offers it |

**Cost later:** storage can be changed by export and import, checked by the
root hash. The published formats are used by witnesses and followers; changing
them means a successor log.

## D5. Receipt algorithm

*Decided with D19, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| a. ES256, number -7 | In the RFC examples; the scitt-cose verifiers accept it; wide hardware support | RFC 9864 marks the number as deprecated |
| b. ESP256, number -9 (same mathematics) | The preferred number | Verifier support not checked |
| c. Ed25519, number -19 | Simple; preferred number; capsule-anchor uses it | Less common in hardware keys |
| **d. ML-DSA-65** | Meant to resist quantum computers | Receipts of 4 KB; few verifiers |

**Choice (D19):** d, always. A classical receipt, a or another, only as a second
one beside it.
**Cost later:** low. A new key and a fresh receipt; old receipts stay valid.

## D6. Who runs the first service, and what waits for it

*Decided, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. The owner, privately** | Real use, no promise to anyone | A log that only its owner uses proves little |
| b. A public instance early | Users can try it | A promise for years, abuse, data protection duties |
| c. Only software, no instance | Least work | Nobody sees it work |

**Choice:** a until stage 3 ends, then decide on b.
**Cost later:** a public log cannot be switched off without hurting its users.

## D7. Removal of a statement body

*Working assumption, 22 December 2026. Decided, 23 December 2026.*

| Option | For | Against |
|---|---|---|
| a. Never | Meets RFC 9943 fully | No answer to a justified erasure request |
| **b. Only if the policy announced it; logged; the digest stays** | An answer exists; all proofs still verify | The removed entry cannot be audited again, which section 5.1.1.2 requires |
| c. Automatic after some years | Limits storage | Turns an exception into a rule |

**Choice:** b, off by default. `init --allow-removal` of 0.1.0 announces it, although
the command that removes comes later: no later version could make up for it. Get legal
advice before the first public instance.
**Cost later:** high. Announcing it afterwards breaks a promise made to
earlier issuers. It also needs D2 option b.

## D8. sipnab's statement

*Working assumption, 22 December 2026.*

Today: JSON payload with event, vCon identifier, hash, time and the store's
URL; `sub` is the vCon's UUID; RS256 or ES256. Both can stay (D17).

| Option | For | Against |
|---|---|---|
| a. Keep it, and open the policy for it | No work | Identifiers and URLs in a permanent log |
| **b. Hash envelope over that JSON plus a 128-bit random salt; JSON kept beside the container** | Meets the default policy; erasing the JSON cuts the link | A verifier needs the JSON too |

**Recommendation:** b. Also replace the UUID in `sub` by a random name kept
in the same JSON, unless others must find all events of a vCon by it.
**Cost later:** low now. Agree on one form with vcon-server first.

## D9. What vcon-server registers

*Working assumption, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. The hash of each server checkpoint** | One statement covers all tenants and records | A proof for one record needs vcon-server's own proof as well |
| b. A statement per vCon at ingest, redaction and purge, as its roadmap now says | Direct proof for each | As many entries as vCons; more data about conversations leaves the server |

**Recommendation:** a, with b as an option per tenant. The roadmap text would
have to change.
**Cost later:** low; both can run side by side.

## D10. CBOR and COSE library

*Working assumption, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| a. `coset` on `ciborium` | Maintained types for COSE | Its errors do not fit our categories, and the headers are kept as they were read anyway |
| **b. `ciborium` with our own COSE types** | One dependency less; exact errors | `ciborium` had its last release in January 2024 |
| c. `minicbor` and our own COSE types | Active; small | More code of ours; licence BlueOak-1.0.0 must be allowed in the licence check |
| d. Our own, extended from sipnab's writer | No dependency | A parser for hostile input is the wrong thing to write oneself |

**Recommendation:** b, never visible in our public types. Whatever the parser,
the statement is encoded again and compared byte by byte.
**Cost later:** low while it stays hidden.

## D11. Who may write

*Working assumption, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. Issuers listed in the policy** | The decision can be repeated by an auditor | The operator must add each issuer |
| b. Anyone with a valid signature | Open | Spam for ever; `iss` means nothing |
| c. OpenID Connect | Easy for people | Needs the network and cannot be repeated years later |

**Recommendation:** a. No access tokens: they could only serve rate limits, and
limits by address and issuer need none.
**Cost later:** low: a new policy statement.

## D12. Policy format and signer

*Working assumption, 22 December 2026.*

| Question | Options | Recommendation |
|---|---|---|
| Format | **Fixed JSON fields**; a policy language such as Rego or JavaScript, as scitt-ccf-ledger has | Fixed fields: an auditor can check them without running a program |
| Signer | **Offline operator key**; the service's key; several people | Offline key. Several signers when there is more than one operator |

**Cost later:** medium. A policy version field makes additions easy, but every
old version must stay readable for as long as the log.

## D13. Receipt before or after witnesses

*Working assumption, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. At once; cosigned receipt on a later request** | Fast; works when witnesses are down | A client that never asks again has the weaker proof |
| b. Only after the quorum | Every receipt can be backed by witnesses | Slower; witnesses can stop the service |

**Recommendation:** a, b as a setting (SCRAPI's 202 covers it). Our clients
ask again.
**Cost later:** low.

*Added 23 December 2026:* the setting is `receipt_after_quorum` in the policy, so
everybody can see it. `POST` answers 202 at once and does not wait two seconds
first, as planned before: the next checkpoint can be ten seconds away, and with
thousands of entries a second the open connections would be the limit.

## D14. Limits of the library

*Working assumption, 22 December 2026.*

| Question | Options | Recommendation |
|---|---|---|
| Input and output | **None**; blocking client; asynchronous client | None: sipnab blocks, vcon-server is asynchronous |
| Minimum Rust | **1.85**; 1.99 as in both projects | 1.85, checked in CI; raising it later is easy |
| Cryptography | **One library, chosen when building**; several at once | See D17 |
| Private keys | None at all; **a build feature `signer`, off by default**; the same code in each program | The feature (decided, 2026-12-22): two programs need the same key code, and the choice of the cryptographic library stays in one crate |

**Cost later:** high after 1.0 for the first row, low for the others.

## D15. Name

*Working assumption, 22 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. Keep `scitt-server`; library `scitt`** | Says what it is; both free on crates.io on 22 December 2026 | Sounds official; "SCITT" is an IETF working group's name |
| b. A name of its own | No confusion; can be protected | The domain is already registered; needs explaining |

**Recommendation:** a, with "independent, not an IETF product" on every front
page. The trademark registers have not been searched.
**Cost later:** rises with every link and package.

## D16. Outside review

*Working assumption, 22 December 2026. Decided otherwise by the owner, 23 December
2026.*

| Option | For | Against |
|---|---|---|
| a. Review of design and code of statement, receipt, tree, restore and rotation, in stage 3 | One review of finished work | Late for basic mistakes |
| b. Design now, code later | Finds mistakes before the entry rule is fixed | Two reviews |
| **c. None before 0.1.0** | Free | The service asks for trust and has not earned it |

**Choice:** c. The versions have no alpha designator from 0.1.0 on, and the programs and
pages no longer say "experimental", without an outside review. What stays is a fact and
not a label: SECURITY.md and the status page say that no independent audit has been made,
and the threat model says what users have to trust the operator for. A review is still
part of stage 3.

## D17. Post-quantum signatures, standards, cryptographic library

*Decided, 22 December 2026. The details are being worked out.*

| Question | Decision | Consequence |
|---|---|---|
| Post-quantum signatures | From the start, for statements, receipts and checkpoints: ML-DSA-65 and ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) beside the classic ones; ML-DSA-44 where the C2SP formats use it | A classic statement can have a post-quantum receipt, and the reverse |
| Which algorithms | Only those approved in the current NIST standards: ECDSA, Ed25519, RSA ([FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final)) and ML-DSA | RSA for statements only, from 2048 bits: PS256 (-37) preferred, RS256 (-257) read and written, PS384 (-38) and PS512 (-39) read only, the last three in a service only if the policy names them for an issuer. Not in receipts: a log chooses a new key, so it needs no old algorithm |
| Which library | Chosen when building: AWS-LC (default) or OpenSSL from 3.5; wolfSSL later | All calls go through one private module, and every verdict is the same with each (LIB-262) |

**Until when.** [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
(final, 27 October 2026), table 2: ECDSA, EdDSA and RSA signatures are
deprecated after 2030 and disallowed after 2035, for all key sizes. A statement
that has to be checked after that needs ML-DSA, or a receipt with ML-DSA made
in time.

**RSA in COSE.** RFC 8812 registers RS256 as "not recommended", RFC 8230
registers PS256 without that mark. So PS256 is preferred for new keys. RFC 8017
section 6 advises one scheme for one key: a key that already signs RS256
elsewhere should stay with RS256, or be replaced.

**PS384 and PS512** were left out at first, to keep the list short. They were added
for reading on 23 December 2026: the example statement of the SCITT working group
and statements of Microsoft are signed with PS384, and both are in FIPS 186-5. The
library writes neither, so the list of what a new user can choose stays as short.

The tree uses SHA-256, as RFC 9942 defines it for this tree type.

**Using a standard algorithm is not the same as using a validated module.**
Nothing here is validated under FIPS 140-3, and the project does not say it is.

**Cost later:** the library can be changed at any time. An algorithm that has
been used stays readable for as long as the log.

## D18. Two receipts with different algorithms

*Decided, 22 December 2026.*

A service that has a classic and a post-quantum receipt key (D17) can give two
receipts for one entry. SCRAPI returns one, and says nothing about a second. A
COSE_Sign1 has one signature, so one receipt cannot carry both.

What must stay true: a client that knows only SCRAPI sends `POST /entries` or
`GET /entries/{id}` and gets one receipt, always of the same algorithm.

| Option | For | Against |
|---|---|---|
| a. `Accept: application/cose; alg=-49` | The usual place in HTTP to choose a form | `application/cose` has one parameter, `cose-type`, and `scitt-receipt+cose` has none. RFC 6838 section 4.3 requires every parameter to be in the registration, so this would be our own meaning in a registered type. Needs `Vary`, and caches keep two forms under one URL |
| b. A header of our own | Easy | RFC 9205 section 4.7 requires new header fields to be registered. Needs `Vary` too |
| **c. `GET /entries/{id}?alg=-49`** | Another URL is another resource, so SCRAPI's own is untouched and caches are right. No registration. capsule-anchor does the same with a name in place of the number | A service that does not know it probably ignores it, so the client must look at the `alg` it got |
| d. A second path, `/entries/{id}/receipts` with all of them | Everything in one request | A list format of our own |
| e. The statement with all receipts attached (394), `/entries/{id}/transparent` | A standard format (RFC 9943 section 7) that holds several receipts; good for an archive | Larger; impossible once a body was removed |
| f. One algorithm per service; register with two services | Nothing to define; two operators are better than one | Two logs to run or trust |

**Choice:** c. In detail:

- Without `alg` the answer is the receipt under the first active key of the
  `keys` statement. That statement is in the log, so the order cannot change
  unseen.
- `alg` is the COSE number. No number: 400. A number the service has no key
  for: 404, like a receipt that does not exist.
- Both receipts are for the same tree size, so one checkpoint serves both.
- `POST /entries` takes no parameter. A client that wants the second receipt
  asks for it after the first, at the location it was given.
- A client finds out which algorithms there are from the key set at
  `/.well-known/scitt-keys`.
- Our client compares the `alg` of the receipt with the one it asked for. If
  they differ, it says that the service has no such receipt.

Option f stays the better protection against a dishonest operator, and needs
nothing from us. Option e can be added later without touching c.

**Cost later:** low. The parameter is an addition; if SCRAPI ever defines a
way, the service can offer both.

## D19. Post-quantum required by default

*Decided, 22 December 2026.*

The default is post-quantum everywhere. A weaker choice is possible where
others need it, but it has a name that says what it is, and it can be seen.

| Where | Default | The weaker choice, and where it shows |
|---|---|---|
| TLS of service and client | TLS 1.3 with ML-KEM; others are refused | `--allow-classical-tls`; warning at every start, metrics |
| Plain HTTP (D22) | Refused, on a loopback address too | `--plain-http` of the service, `--allow-http` of the client; warning at every start and call |
| Receipts | ML-DSA-65 or -87 | A classical key as a second one (D18), never instead; listed in the log |
| Operator keys | ML-DSA-65 or -87 | None |
| Checkpoints | ML-DSA-44, the one ML-DSA that the C2SP formats have | An Ed25519 line beside it, for witnesses that ask for one; listed in the log |
| Statements of issuers | ML-DSA-65 or -87 | `algorithms` of one issuer in the policy; in the log, marked at every entry |
| `scitt-client` | ML-DSA-65 keys; a post-quantum receipt or an error; `verify` counts ML-DSA signatures only | Options for one call |
| The library | Reads everything | Says of each signature what it is, and has one check for all of them |

**What it protects**

- **ML-KEM** ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)): traffic
  that somebody records today and could read later with a quantum computer.
  The groups of [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) join
  ML-KEM with a classical exchange, so both have to be broken.
- **ML-DSA** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)): the
  signatures, for the years the log lives. Who can forge a classical signature
  one day can make a receipt or a statement with a date of today.
- **SHA-256 in the tree** is not weakened in a way that matters here. NIST takes
  the search for a collision in a 256-bit hash as the measure of one of its
  post-quantum security categories
  ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)).

**What it does not protect**

- Who the server is, unless the client demands a certificate with ML-DSA
  ([D24](#d24-certificates-with-ml-dsa-in-tls)). That matters only against an
  attacker who has a quantum computer at the time of the connection.
- Statements of issuers with a classical signature. A post-quantum receipt shows
  that such a statement was in the log at a time; that keeps its value if the
  time is before the classical signature could be forged.
- Anything, if ML-KEM or ML-DSA has a flaw that is not known yet.

**The price**

- Many SCITT services and clients do not know ML-DSA yet. A client that knows
  only SCRAPI and ES256 cannot check our first receipt; the operator has to add
  a classical key for it, and it has to ask with `alg`.
- Old TLS clients cannot connect: those without TLS 1.3 or without ML-KEM.
- Size: a statement with ML-DSA-65 has 3.5 KB in place of 0.25, so a log grows
  about ten times faster (see the design, Growth).

**Cost later:** loosening is an option or a policy. A signature that is in the
log stays what it is.

## D20. A key that is not in a file

*Working assumption, 23 December 2026.*

| Option | For | Against |
|---|---|---|
| **a. A program: the message on standard input, the signature on standard output** | Works with every device that has a command or a library, in any language; no dependency; nothing of a vendor here | One more small program for the user, who can get it wrong. So every signature is checked before it is used |
| b. PKCS #11 in the programs | One standard for HSMs and smart cards | A C library loaded into the process, `unsafe` code, and the cloud services have their own interfaces |
| c. The libraries of the cloud providers | Nothing to write for their users | Many dependencies, access keys and a network in a program that has to work offline |
| d. Two steps: write the message to a file, read the signature from another | Works on a machine without any connection | Two commands and a state between them. A program of option a can do the same: it writes the message and waits for the file |

**Recommendation:** a, for `scitt-client sign` and for the `sign` step of `policy`,
`keys` and `override`. In the library it is a trait, and the caller brings the rest.

The program gets no arguments: a list of them in one option needs rules for
quotation marks, which is a small shell. It is a file of the user, so it can hold
them itself, and the environment reaches it.

**Not for the keys of the service.** It signs at every commit and for each receipt,
so a program that is slow or fails would stop the log. The operator key is needed
only for a change, and whoever has it decides who may register: it is the one that
most deserves a device.

**Cost later:** low. Other ways to reach a key can be added beside it.

## D21. Certificates of issuers

*Working assumption, 23 December 2026.* The rules are in section 3.10 of the
specification.

**Every rule starts strict.** A later version can take more: `verify` still agrees
with every old entry. It cannot take less without calling an entry wrong that an
earlier version let in.

### Which library checks a path

| Option | For | Against |
|---|---|---|
| **a. rustls-webpki, 0.103.17** | Already in the server and the client, for TLS; active; ISC; Rust 1.71; the signatures can be checked by the library that the build has | Made for TLS: it hands out neither the key usage nor the purposes, and does not look at the trusted certificate itself |
| b. The path validation of AWS-LC or of OpenSSL | Complete | Two implementations with two sets of rules, against LIB-262; not in the interface of aws-lc-rs |
| c. A parser and a validation of our own | Exactly our rules | A second one to keep right, for hostile input |

**Choice:** a. It parses each certificate, builds the path and checks names,
signatures, dates, `cA`, path lengths, critical extensions and name constraints.
What it leaves to its caller are a few lines that find one extension in a
certificate that it has already read.

### Extended key usage

RFC 9943 says nothing about it. RFC 5280 (section 4.2.1, "Extended Key Usage") says that a certificate with
the extension must only be used for one of the purposes in it.

| Option | For | Against |
|---|---|---|
| a. Ignore it | Every certificate works | The certificate of a web server could sign statements, although its authority says that it is for something else |
| b. Always require code signing | One rule. [cosign](https://github.com/sigstore/cosign) does this for the certificates that it checks | Refuses certificates without the extension, and authorities with a purpose of their own |
| **c. If it is there, it has to fit: code signing, or a purpose that the policy names** | Keeps to RFC 5280; a private authority needs no special certificates; an authority's own purpose can be named | Two cases to explain |

**Choice:** c, for every certificate of the path. `anyExtendedKeyUsage` does not
count, because it says nothing about the use here. If the policy names purposes,
the issuer's certificate has to have one of them.

### What else was chosen

- **The name.** `iss` has to be a URI name of the certificate, byte for byte. The
  policy can turn that off for one issuer, and the operator sees a line in capital
  letters before signing it.
- **Name constraints.** `webpki` evaluates none for URIs. An authority that is held to
  some names could still name any issuer, so a path with constraints is refused as
  long as the name counts. Evaluating them for URIs can come later.
- **Every authority under a trusted certificate can name any issuer of the rows that
  share it.** Nothing in a certificate prevents that. An operator who does not want it
  names an issuing certificate for each issuer, not the root above them.
- **One table.** The policy has each trusted certificate once, and the rows name it by
  its SHA-256. One root with ML-DSA-65 takes 7 KB in base64, a row 64 characters.
- **The time** is that of the registration, and the trusted certificate has to be
  valid then, too. A statement that is registered stays good when the certificate
  expires.
- **ML-DSA** (FIPS 204) in the whole path, unless the row of the issuer has a
  classical algorithm. Public authorities issue no such certificates yet as far as we
  know, so the first users are private ones.

**Cost later:** low where a rule is loosened, high where one is tightened.

## D22. Plain HTTP on the same machine

*Decided, 23 December 2026.*

Plain HTTP is off by default, on a loopback address too. While the server is down,
any local program can take its port and answer in its place. A container network or
an SSH tunnel can also make another machine look like this one. With TLS the client
notices both.

| Who | Default | The weaker choice |
|---|---|---|
| Service and witness | No start without a certificate | `--plain-http` for a proxy on the same machine; `--insecure-plain-http-on-network` for any address |
| Client | `https` | `--allow-http`, for loopback addresses only |
| Witness to a log, log to a witness, copy of a log | `https` | `--allow-http-to-logs`, `--allow-http-to-witnesses`, `--allow-http-to-log`, for loopback addresses in numbers only |

**The name `localhost`** is what a machine says it is. The client takes it if every
address that it resolves to is a loopback one, and connects to an address that it
checked. One loopback address among others is not enough, and a second lookup could
have another answer:
[an advisory for a container engine](https://github.com/advisories/GHSA-7cfq-22r6-qp73)
describes both faults together.

**The certificate for a first try** comes from a command:

| Option | For | Against |
|---|---|---|
| **a. `cert create` makes an authority, lets it sign one certificate, and drops the key of the authority** | One step, one file for the client, no new dependency. Whoever steals the key of the service cannot make another certificate that the clients trust | It ends after 90 days, and each client needs a new `ca.pem` then |
| b. A certificate that signs itself | One file less | The clients trust its key as they trust an authority: whoever steals it can make certificates for every host, with any end |
| c. The service makes one at its first start, as some servers do | No step | A service with a wrong path to its certificate would start all the same, with one that nobody trusts. It would write a private key without being asked. The client needs a copy anyway |
| d. A small certificate authority with a key that is kept | New certificates without a new copy for the clients | One more key to guard, which can make a certificate for every name |

It makes a classical certificate and one with ML-DSA, each with an authority of its
own ([D24](#d24-certificates-with-ml-dsa-in-tls)).

**The metrics stay plain HTTP**, on a loopback address of their own. They have no
statement and no key in them, and the programs that read them are on the same
machine.

**Cost later:** loosening is an option. A log made with an `http` address keeps it,
because it is in the answers of the service.

## D23. How the service grows

*The aim: decided, 23 December 2026. The way: working assumption, 23 December 2026.*

The service has to support large numbers of clients, issuers, logs and entries. That
comes before "one program and one SQLite file" of D4, and before any other choice here
that stands against it. What does not change is the entry rule (D2), and that nothing
acknowledged is lost.

| Option | For | Against |
|---|---|---|
| a. One SQLite file for each log, as now | One transaction; one file to back up | A backup copies everything each time; no web server or object store can serve the entries |
| **b. Many logs in one service, each with one writer. SQLite has the index and the newest entries; finished parts of a log become files that never change, on a disk or in an object store** | More logs give more writers; backups copy only what is new; a CDN can serve nearly all reads; a log of 0.1.0 goes on as it is | Two places to read, check and restore from; the form of the files is one more promise |
| c. PostgreSQL | Others know how to run it, copy it and switch over | A second service. The order of a log still needs one writer, and signatures are what limits a service, not SQLite |
| d. Several front processes for one writer | Signatures on more machines | One machine with 14 processors reaches about what one writer can take; see [capacity](capacity.md) |

**Choice:** b. d can come later for a log that needs it. c is taken up again if somebody
needs a second machine to take over a log at once.
**Cost later:** low for more logs. The files have to be readable for ever once a log has
them. More in [the design](design.md#growing-further).

## D24. Certificates with ML-DSA in TLS

*Working assumption, 23 December 2026.*

A certificate with a key for ML-DSA
([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)) shows who the server is to
clients that do not want to rely on a classical signature. The numbers of these
signatures in TLS are in
[draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/). That is
no RFC yet: if a number changes before it is one, a new version of this project
follows. It is for TLS 1.3 only.

| Option | For | Against |
|---|---|---|
| **a. Two certificates; the server chooses by what the client offers** | Every client gets the best that it can check, and those without ML-DSA see no change | Two files to renew. A client that offers ML-DSA has to trust the authority of the new certificate, or it cannot connect |
| b. Only one with ML-DSA | Nothing classical | Most TLS clients of today cannot connect. It is possible by giving one certificate only |
| c. One classical certificate until public authorities issue others | Nothing to do | A client in a private network cannot have more, though both sides could |

**The order of steps matters.** A client says which signatures it can check, not which
authorities it trusts, so the server cannot see that a client would refuse the new
certificate. For a running service: first give the new authority to every client, then
add the certificate. The start warns if the two certificates are from two authorities,
and the metrics count the clients that end the connection because they do not know the
authority. `cert create` gives both of its authorities one name and puts them in one
`ca.pem`.

**Two certificates are no protection by themselves.** A client that trusts a classical
authority too, as with the `ca.pem` that has both, takes a classical certificate from
whoever answers. Somebody who can break ECDSA can then take the place of the service.
Only `--require-post-quantum-certificate` stops that: the client offers nothing but
ML-DSA and sends nothing to a server without it. It is off by default because, as far
as we know, no public authority issues such certificates.

**What stays classical, and why**

| What | Why | What you can do |
|---|---|---|
| Certificates of public authorities | As far as we know none issues ML-DSA | A certificate of your own authority and the option above |
| X25519, P-256 and P-384 inside the key exchange | They are joined with ML-KEM: an attacker has to break both | Nothing is needed |
| A key exchange without ML-KEM | Peers without it | Refused unless an option allows it: `--allow-classical-tls`, `-to-log`, `-to-logs` or `-to-witnesses`. Then the traffic can be recorded now and read later |
| The second line of a checkpoint, with Ed25519 | Some witnesses know nothing else | It is there only with `--classical-checkpoint-key`. Trust the line with ML-DSA-44 |
| Witnesses with an Ed25519 key | Their operators chose it | A quorum that needs witnesses with ML-DSA-44 |
| A second receipt key, with ES256 | Clients that know no ML-DSA | It is there only with `--classical-receipt-key` |
| Statements and certificates of issuers with a classical key | Their tools, devices or authorities know nothing else | They are refused unless the policy names the issuer, with `--classical-issuer` or `--classical-issuer-root` |
| Classical receipts and signatures that `scitt-client` takes | Other services, and entries from before | Only with `--allow-classical-receipt` or `--allow-classical-signatures`, for one call |
| The signed statements of the releases and of the container image | GitHub and Sigstore make them, with ECDSA | Build from the source |
| Signatures of the commits | As far as we know GitHub checks none with ML-DSA | Nothing yet |
| The connection between a proxy and its clients | The service does not see it | Set the proxy up for ML-KEM |

**Cost later:** these are options. If public authorities issue such certificates, the
demand can become the default of the client.
