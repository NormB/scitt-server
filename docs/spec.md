# Specification of scitt and scitt-server

State: 23 December 2026, with 0.2.0. It says exactly what the library `scitt`
and the program `scitt-server` do. The reasons are in [design.md](design.md),
the choices in [decisions.md](decisions.md).

**Part 1, the library, is complete.** Part 2, the server, is complete enough
to start building it; what is open is listed in section 19. Part 4, the
witness, says what `scitt-server witness` does. Part 6 is about copies of a log, part 7 about lists of files.

## 1. Conventions

- MUST, MUST NOT, SHOULD and MAY have the meaning of
  [BCP 14](https://www.rfc-editor.org/info/bcp14) when in capitals.
- Each requirement has a number that is never used again for another one:
  `LIB-` for the library, `SRV-` for the server, `CLI-` for the client,
  `WIT-` for the witness, `CNF-` for the conformance program, `MCP-` for the
  tools of an AI agent.
- **Source** names where a requirement comes from. **Own** means it is our
  decision, with its number in decisions.md where it has one. A stricter rule
  than the standard is always marked Own.
- **Test** names a case in [vectors](vectors/), or says how it is checked.
- `||` joins byte strings. `h'...'` is a byte string in hexadecimal. SHA-256
  is written `H(...)`.

| Short | Document |
|---|---|
| 8949 | [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html), CBOR |
| 9052, 9053 | [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html) and [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053.html), COSE |
| 9162 | [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html), Merkle tree |
| 5280, 9881 | [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html), certificates and their paths, and [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html), ML-DSA in them |
| 9360 | [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360.html), certificates in COSE |
| 9597 | [RFC 9597](https://www.rfc-editor.org/rfc/rfc9597.html), CWT claims in headers |
| 9679 | [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html), key thumbprint |
| 8230, 8812 | [RFC 8230](https://www.rfc-editor.org/rfc/rfc8230.html) and [RFC 8812](https://www.rfc-editor.org/rfc/rfc8812.html), RSA in COSE |
| 9864 | [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html), algorithm numbers |
| 9942 | [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html), COSE receipts, with its [errata](https://www.rfc-editor.org/errata_search.php?rfc=9942) |
| 9943 | [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html), SCITT architecture |
| 9964 | [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), ML-DSA in COSE |
| 9995 | [RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html), hash envelope |
| SCRAPI, 10103 | [RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html), the SCITT Reference APIs |

### Error categories

Every refusal has exactly one category. The vectors name it. Each vector has
one fault, so the order of checks does not matter for them.

| Category | Meaning |
|---|---|
| `encoding` | Not one CBOR item in the form of section 2 |
| `header` | A COSE part or header is missing, misplaced or of the wrong type |
| `critical` | The `crit` header cannot be satisfied |
| `claims` | CWT claims missing or wrong |
| `unsupported` | Well formed, but an algorithm or tree type the library does not have |
| `key` | No trusted key fits, the key is not of the algorithm's type, or a key line is malformed (LIB-509) |
| `proof` | A proof is malformed or cannot belong to its stated tree |
| `signature` | The signature does not verify over the bytes rebuilt |
| `issuer` | The receipt names another log than the caller expects |
| `chain` | The certificates of an issuer do not lead to a trusted one, or break a rule of section 3.10 |
| `certificate-time` | A certificate had expired at the time that counts, or was not valid yet |
| `certificate-name` | The issuer's certificate does not have the name of the issuer |
| `limit` | A size limit is exceeded |
| `note` | A checkpoint, proof file, witness policy or list of files is malformed |
| `quorum` | A valid checkpoint has too few witnesses for the policy |
| `url` | The address of a service has a wrong form, or is not on its host |

`fork` is a result with both checkpoints (LIB-531), not a refusal.

---

## Part 1: the library

## 2. CBOR

The library reads one strict form of CBOR for statements, receipts, proofs
and keys. RFC 8949 allows more.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-101 | Input MUST be exactly one data item with nothing after it. | Own | `trailing-byte`, `truncated` |
| LIB-102 | Every integer, length and tag number MUST be in its shortest form. | 8949 4.2.1; as a condition: Own | `long-payload-head`, `proof-long-integer` |
| LIB-103 | Indefinite lengths MUST be refused. | 8949 4.2.1; as a condition: Own | `indefinite-outer` |
| LIB-104 | Allowed types: integers from -2^63 to 2^63-1, byte strings, text strings in valid UTF-8, arrays, maps, `true`, `false`, `null`. Floats, `undefined`, other simple values, and tags MUST be refused, also under labels the library does not read. The one tag allowed is 18, around the whole COSE_Sign1; LIB-238 has the one exception. | Own | `float`, `inner-tag`, `wrong-tag`, `iat-float` |
| LIB-105 | Map keys MUST be integers or text strings, and MUST be unique within a map. | 9052 3 (unique labels); key types: Own | `duplicate-label` |
| LIB-106 | The order of map keys MUST NOT matter when reading. | 9052 3: the signed bytes are kept as they came | `map-order` |
| LIB-107 | The outer item is at level 1, its elements at level 2, and so on; tag 18 does not count. An item below level 16 MUST be refused. A byte string that is decoded on its own (a protected header, a proof) starts again at level 1. | Own | Own test: 16 accepted, 17 refused |
| LIB-108 | Lengths MUST be checked against the bytes that are left before memory is reserved. | Own | Own test: a head that claims 2^32 elements |
| LIB-109 | Everything the library writes MUST be deterministic: shortest form, definite lengths, map keys in the bytewise order of their encodings. | 8949 4.2.1 | All `accept` cases, byte for byte |

For receipts, sections 2 and 5 accept and refuse the same as all 90 cases of
the published [scitt-cose][sc] file `cll-receipt/receipt-vectors.json`. That
was checked on 22 December 2026 with a program written from this text.

## 3. Statements

### 3.1 Form

A statement is a COSE_Sign1 with tag 18 (9943 6.1):

```text
S = h'd284' || bstr(protected) || unprotected || bstr(payload) || bstr(signature)
```

`bstr(x)` is the shortest CBOR head for a byte string of that length, then x.
`protected` is an encoded map; its bytes are never decoded and written again.
The signature is made over (9052 4.4):

```text
ToBeSigned = h'846a5369676e617475726531' || bstr(protected) || h'40' || bstr(payload)
```

which is the array `["Signature1", protected, h'', payload]`.

| Label | Name | Value | Written by the library |
|---|---|---|---|
| 1 | `alg` | integer | Always |
| 2 | `crit` | array of labels | Never |
| 3 | content type | text or unsigned integer | Only for a content payload |
| 4 | `kid` | byte string | When the issuer's key is not in a certificate |
| 15 | CWT claims | map: 1 `iss` text, 2 `sub` text, 6 `iat` integer, seconds since 1970 | Always, with `iss` and `sub`; `iat` if given |
| 16 | `typ` | text or unsigned integer | If given |
| 33 | `x5chain` | one certificate: byte string; two or more: array of byte strings, issuer's first | When certificates are used |
| 34 | `x5t` | array: hash algorithm, hash of the first certificate | If asked for |
| 258 | `payload-hash-alg` | integer: -16 SHA-256, -43 SHA-384, -44 SHA-512 | Always in a hash envelope |
| 259 | `preimage-content-type` | text or unsigned integer | If given |
| 260 | `payload-location` | text | If given |
| 394 | `receipts` | array of byte strings, each a receipt; **unprotected** | When receipts are attached |

### 3.2 Writing

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-201 | The library MUST build a hash envelope from an issuer, a subject, a hash algorithm and a digest: 258 present, payload the digest, 3 absent. | 9995 4 | `ed25519-kid`, `sha512-digest` |
| LIB-202 | It MUST refuse a digest whose length is not that of the algorithm: 32, 48 or 64 bytes. | Own (D3) | Own test |
| LIB-203 | It MUST be able to build a statement with a content payload and label 3, for the service's own statements. This MUST be a separate function, so that content is never logged by mistake. | 9943 6; separation: Own (D3) | `embedded-payload` |
| LIB-204 | The CWT claims MUST contain `iss` and `sub`, neither empty. | 9943 6; not empty: Own | Own test |
| LIB-205 | At least one of `kid`, `x5t`, `x5chain` MUST be in the protected header. | 9943 6 | Own test |
| LIB-206 | With `x5t` or `x5chain`, `iss` MUST be a URI of 1 to 8192 characters. A URI here is a letter, then letters, digits, `+`, `-` or `.`, then `:`, then at least one more character, all of them characters RFC 3986 allows, with every `%` followed by two hexadecimal digits. | 9943 6, RFC 3986 3 | `es256-x5chain-1`; own test |
| LIB-207 | A `kid` chosen by the library MUST be the SHA-256 thumbprint of the public key, 32 bytes. A caller MAY give another. | 9679; as default: Own | `keys.json` |
| LIB-208 | The unprotected header MUST be the empty map until receipts are attached. | 9943 6.3 | All `accept` cases |
| LIB-209 | The library MUST give the caller the ToBeSigned bytes and take back the signature, so that a key can be in a file, a token or another process. It MUST NOT need a private key itself. | Own (D14) | `to_be_signed` in every case |
| LIB-210 | A signature MUST have the length of its algorithm in section 3.5. For ECDSA it is `r || s`, each in the length of the curve; a DER signature MUST be refused. | 9053 2.1, 9964 5 | `es256-kid`, `es384-kid`, `short-ml-dsa` |

### 3.3 Reading

There are two levels, two functions:

- **COSE level**: LIB-220 to 224 and 228 to 230. Enough to check a signature
  and to compute the entry of a statement made elsewhere.
- **SCITT level**: all of them. What our service registers.

Statements in use elsewhere, even registered ones, miss the second level: one
from scitt-ccf-ledger among the scitt-cose vectors has no `sub`.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-220 | The item MUST be tag 18 around an array of four: byte string, map, byte string or `null`, byte string. | 9943 6.1, 9052 4.2 | `untagged`, `wrong-tag` |
| LIB-221 | An empty protected byte string MUST be read as an empty map. | 9052 3 | Own test: refused as `header`, no `alg` |
| LIB-222 | A label MUST NOT be in both headers. | 9052 3 (SHOULD); MUST: Own | `label-in-both` |
| LIB-223 | `alg` MUST be in the protected header and be an integer. | 9943 6.1 | `no-alg`, `alg-unprotected` |
| LIB-224 | `crit`, if present, MUST be a protected, non-empty array of labels. Each MUST be present in the protected header. At the SCITT level each MUST be one of 1, 3, 4, 15, 16, 33, 34, 258, 259, 260, whose rules are checked there. At the COSE level only 1 is allowed, because nothing else is checked. | 9052 3.1 | `crit-unknown`, `crit-absent`, `crit-unprotected`, `crit-258`, `crit-alg` |
| LIB-225 | LIB-204, LIB-205 and LIB-206 MUST be checked, an empty `iss` or `sub` included. | 9943 6 | `no-claims`, `no-iss`, `no-sub`, `no-key-hint`, `x5chain-iss-not-uri`, `claims-unprotected`, `kid-unprotected` |
| LIB-226 | 258, 259 and 260 MUST NOT be in the unprotected header. With 258 present, 3 MUST NOT be in either. 259 or 260 without 258 MUST be refused. | 9995 4 | `unprotected-258`, `hash-envelope-content-type`, `preimage-type-alone` |
| LIB-227 | `x5chain` MUST be a byte string or an array of at least two. `x5t` with -16, -43 or -44 MUST have the length of that hash, and, if there is an `x5chain` in either header, MUST be the hash of its first certificate; else `header`. Any other hash beside an `x5chain` is `unsupported`: nobody would have compared it. | 9360 2; the refusals: Own | `es256-x5chain-2`, `x5t-sha384`, `x5t-binds-unprotected-chain`, `x5chain-array-of-1`, `x5t-mismatch`, `x5t-sha384-mismatch`, `x5t-sha512-mismatch`, `x5t-unprotected-chain`, `x5t-length`, `x5t-unknown-hash` |
| LIB-228 | A statement with payload `null` MUST be readable. Checking its signature needs the payload from the caller; without it the result is `header`. A payload given for a statement that has one MUST be refused. | 9052 4.1 | `detached`; own test |
| LIB-229 | Labels and claims the library does not know MUST be kept and shown to the caller, not refused. | 9052 3 | `extra-label`, `extra-claim` |
| LIB-230 | The signature MUST be checked over the protected bytes as received. | 9052 4.4 | `map-order`, `bad-signature`, `changed-payload` |
| LIB-231 | Certificates MUST be returned as bytes, and with them whether they are signed (protected header), bound by `x5t`, or not bound at all. This function does not check them, and its documentation MUST say so; section 3.10 does. | 9360 2; Own | `x5t-binds-unprotected-chain`; own test |

| LIB-232 | The two levels MUST be separate functions, and the result type MUST show which was used. | Own | scitt-cose `v1` vectors at the COSE level |
| LIB-233 | The library MUST attach receipts: label 394, an array of byte strings, those already there first. Protected bytes, payload and signature MUST NOT change. If the result is longer than the limit for reading, the result is `limit`; if 394 is in the protected header, `header`. | 9942 4.3, 9943 7 | Own test: the entry stays the same |
| LIB-234 | It MUST take the receipts out again, as bytes and unchecked. A label 394 that is not a non-empty array of byte strings is `header`. | 9942 4.3 | Own test |
| LIB-235 | Asked for the digest, the library MUST tell apart: a digest; a statement that is no hash envelope; and an envelope without payload (`header`), with an unknown hash (`unsupported`), or with a payload of the wrong length (`header`). Reading and checking such an envelope succeeds. | Own | `digest-length`; own test |
| LIB-236 | At the SCITT level a statement with 395 or 396 in either header MUST be refused: `header`. With its root put in as the payload, a receipt would otherwise be a valid statement of the log, about a subject that somebody else chose. The documentation MUST say that a log's receipt key must not be trusted as an issuer's key, and that the COSE level does not refuse this. | Own; 9943 6 calls a receipt a kind of statement | `receipt-as-statement`, `receipt-as-statement-bare` |
| LIB-237 | A successful check of the signature MUST return a type of its own, which gives issuer, subject, payload, key and entry. The type before the check MUST say in its documentation that nothing in it is proven. | Own | Compile-time |

| LIB-238 | The tag 1 around the integer of claim 6 (`iat`) in the protected header MUST be read at the COSE level, as that integer, and the result MUST say that it was there. The signature and the entry are over the bytes as received. At the SCITT level it is `claims`, also if the statement was read at the COSE level first. The tag in another place, another tag, or anything but an integer in it is `encoding` at both levels. | [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392.html) 2: the tag MUST be left out; reading it: Own, because issuers write it | `iat-tagged` in `accept_cose_level`, `iat-tagged-*`, `iat-other-tag`, `iat-long-tag`, `nbf-tagged` |
| LIB-239 | At the COSE level the library MUST give the CWT claims without a check of their types, and the digest of a hash envelope. For the digest the rules of LIB-226 for 3, 258, 259 and 260 MUST hold, else `header`. | 9995 4; Own | Own test |

### 3.4 The hash-only profile

One function checks a statement against the default registration policy, so
that a client can check before it sends and the server uses the same code.

| No. | Requirement | Reason word | Test |
|---|---|---|---|
| LIB-240 | 258 MUST be present. | `content-payload` | `embedded-payload` |
| LIB-241 | The hash algorithm of the payload, and of `x5t` if present, MUST be -16, -43 or -44. | `hash-algorithm` | `x5t-other-hash-alone`; own test |
| LIB-242 | The payload MUST be present and have exactly the length of that hash. | `payload-missing`, `digest-length` | `digest-length` |
| LIB-243 | Protected labels MUST be among 1, 4, 15, 16, 33, 34, 258, 259. | `header-not-allowed` | `extra-label`, `payload-location` |
| LIB-244 | Claims MUST be among 1, 2, 6. | `claim-not-allowed` | `extra-claim` |
| LIB-245 | The unprotected header MUST be empty or hold 394 only. | `unprotected-not-allowed` | Own test |
| LIB-246 | `iss` at most 512 characters; `sub` at most 256; neither with a control character (U+0000 to U+001F, U+007F to U+009F). | `claim-length`, `claim-character` | Own test |
| LIB-247 | Text values of 16 and 259 at most 127 characters; `kid` at most 64 bytes; at most 4 certificates; the statement at most 49,152 bytes in the form of LIB-301. Four certificates with ML-DSA-87 keys and signatures fit. | `header-length`, `certificates`, `statement-length` | Own test |

The content of certificates is not looked at here. Section 3.10 refuses those that
are not part of the issuer's path.

Source of all: Own (D3). The limits are values the caller can change; the
defaults are these.

### 3.5 Algorithms and keys

For statements and for receipts, the rows with RSA for statements only:

| `alg` | Name | Key | Signature | COSE key |
|---|---|---|---|---|
| -7, -9 | ES256, ESP256 | P-256 | 64 bytes | type 2, curve 1 |
| -35, -51 | ES384, ESP384 | P-384 | 96 bytes | type 2, curve 2 |
| -19, -8 | Ed25519, EdDSA | Ed25519 | 64 bytes | type 1, curve 6 |
| -49 | ML-DSA-65 | 1952 bytes | 3309 bytes | type 7, `alg` -49, `pub` (-1) |
| -50 | ML-DSA-87 | 2592 bytes | 4627 bytes | type 7, `alg` -50, `pub` (-1) |
| -37 | PS256 | RSA, 2048 to 8192 bits | As long as the modulus | type 3, `n` (-1), `e` (-2) |
| -38, -39 | PS384, PS512 | The same | The same | The same |
| -257 | RS256 | The same | The same | The same |

ML-DSA is that of FIPS 204, algorithms 2 and 3, with an empty context (9964 5).
ML-DSA-44 (-48) is for witnesses and checkpoints only, section 6.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-250 | These algorithms MUST be supported, and no others. Another number is `unsupported`, and so are -37, -38, -39 and -257 in a receipt. | Own (D17); numbers: 9053, 9864, 9964, 8230, 8812 | `esp384-kid`, `ml-dsa-65-kid`, `ml-dsa-87-kid`, `ml-dsa-44`, `unknown-alg`, `ps256`, `alg-258`, `alg-259`, `alg-65535` |
| LIB-251 | The algorithm fixes the key as in the table. Another key is `key`. If a COSE key states an algorithm, it MUST be exactly the one used. | 9053 2.1, 9864, 9964 3 | `alg-key-ml-dsa`, `alg-key-p384`, `alg-of-other-key`, `ml-dsa-other-set`, `es256-under-rsa` |
| LIB-252 | The thumbprint MUST be taken over the members 1, -1, -2, -3 for type 2; 1, -1, -2 for types 1 and 3; 1, 3, -1 for type 7. | 9679 4, 9964 6 | `keys.json`; the keys of 9964 A.2 |
| LIB-253 | The library MUST NOT choose an algorithm for the caller. The documentation MUST say which ones resist a quantum computer. | Own (D17) | Review |
| LIB-254 | -8, -38 and -39 MUST be refused when writing. -8 is deprecated and does not name the curve. PS384 and PS512 are there to read what others have signed; who chooses anew has PS256. | 9864 4.2.2; -38 and -39: Own (D17) | Own test |
| LIB-255 | An Ed25519 key MUST be refused as `key` if it is one of the eight points of small order, if its y is not below 2^255 - 19, or if it stands for x = 0 with the sign bit. Under a key of small order one signature can fit every message. Others may be read: nothing verifies under a key that is no point of the curve, and a key with a part of small order (mixed order) is one that only its holder can sign for. | [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) 5.1.3; small order: Own | `ed25519-small-order-1` to `-8`, `ed25519-y-not-below-p`, `ed25519-y-18-over-p`, `ed25519-x-0-signed` |
| LIB-256 | An RSA key MUST have an odd modulus of 2048 to 8192 bits and an odd exponent above 2^16 and below 2^33, both in their shortest form; else `key`. FIPS 186-5 allows exponents up to 2^256; AWS-LC takes none over 33 bits, so the library refuses them itself and every build gives the same answer. | 8230 4, 8812 2, [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) 5.4 (e); 8192 and 2^33: Own | `rsa-*` in `keys.json` |
| LIB-257 | PS256 MUST use SHA-256, MGF1 with SHA-256, and a salt of exactly 32 bytes. PS384 and PS512 MUST use SHA-384 and SHA-512, also in MGF1, and a salt of exactly 48 and 64 bytes. | 8230 2 | `ps256-kid`, `ps384-kid`, `ps512-kid`, `ps256-salt-20`, `ps256-signed-as-rs256`, `ps256-short`, `ps256-long`, `ps384-*`, `ps512-*`; [Wycheproof](https://github.com/C2SP/wycheproof) |
| LIB-258 | RS256 MUST be PKCS #1 v1.5 with SHA-256, the parameters of the hash algorithm written as `NULL`. A signature without them is `signature`. The documentation MUST recommend PS256 instead, and one key for one of the two only. | 8812 2 and 5.2 ("not recommended"); [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) 6 (one scheme per key); refusing the form without `NULL`: Own | `rs256-kid`, `rs256-no-null`; review |
| LIB-259 | An RSA key in the form of X.509 MUST be read if its algorithm is `rsaEncryption` with the parameters `NULL`, and refused as `key` if it is anything else. | RFC 8017 A.1; refusal: Own | Own test |
| LIB-260 | A backend MUST refuse, as `signature`: r or s that is 0 or not below the order; an Ed25519 S not below the order; an ML-DSA signature made with a context. | FIPS 186-5 6.4.2, RFC 8032 5.1.7, 9964 5 | `ecdsa-r-0`, `ecdsa-s-0`, `ecdsa-both-0`, `ecdsa-r-n`, `ecdsa-s-n`, `ed25519-s-plus-l`, `ml-dsa-context` |
| LIB-261 | The cryptographic library MUST be chosen when building, by one of the features `aws-lc` (the default) and `openssl`. None or both MUST be a compile error. | Own (D17) | CI builds: each alone, both, none (`scripts/check-openssl.sh`) |
| LIB-262 | Every verdict MUST be the same with each of them. Where they differ, the rule is this text's and the library applies it itself. | Own (D17) | All tests of the crate and the [Wycheproof](https://github.com/C2SP/wycheproof) cases, with each |
| LIB-263 | With `openssl`, a library older than 3.5 has no ML-DSA. The crate MUST then answer `unsupported` for every operation with a key, of any type, and say why. It MUST NOT work in part. | Own (D17) | Own test with a version that is too old |

### 3.6 Private keys (feature `signer`)

A build feature of the library, off by default. The programs of this project
use it.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-270 | Without the feature, code that makes, reads or uses a private key MUST NOT be compiled. With it, LIB-209 still holds: the caller can sign every form without this feature. | Own (D14) | Build without the feature |
| LIB-271 | The library MUST make keys of the types P-256, P-384, Ed25519, ML-DSA-44, ML-DSA-65 and ML-DSA-87, and read and write them as one PEM block `PRIVATE KEY`, not encrypted. RSA is refused. An encrypted block, a second block or text around it is `key`. A text over 16,384 bytes is `limit`. An ML-DSA key MUST be written in the seed form; the seed form, `expandedKey` and `both` MUST be read. A key read as `expandedKey` has no seed, so writing it is `key`. | [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468.html) 10, [RFC 5958](https://www.rfc-editor.org/rfc/rfc5958.html), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) 6; limits: Own | The keys of `keys.json`, encoded by the test; own tests |
| LIB-272 | A signature MUST have the form of LIB-210. | 9053 2.1, 9964 5 | Own test: a statement for each algorithm |
| LIB-273 | A private key MUST NOT be in debug output or in an error. Memory of the library that held one MUST be overwritten before it is freed. The documentation MUST say that the caller's own copy of the PEM text is the caller's to erase. | Own | Own test; review |
| LIB-274 | The library MUST NOT write a key to a file. The documentation MUST say how the caller has to do it. | LIB-601 | Review |
| LIB-275 | A private key together with a public key, or with a second form of itself, that does not belong to it MUST be refused as `key`. | RFC 9881 6; as a condition: Own | Own test |
| LIB-276 | Signing a statement or a receipt MUST refuse a key that is not one for its algorithm, or not the one that LIB-291 calls named: `key`. -8 is refused as in LIB-254. | Section 3.5 | Own test |

### 3.7 Post-quantum

A signature is **post-quantum** here if it is ML-DSA (FIPS 204): -49 or -50 for
statements and receipts, type `h'06'` for checkpoints and cosignatures. Every
other one is **classical**.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-280 | The library MUST read and check classical signatures as well: it has to understand what others make. It MUST say of every algorithm, key and key line whether it is post-quantum. | Own (D19) | Each algorithm of section 3.5, each type of section 6.1 |
| LIB-281 | One type MUST answer for everything at once: given a checked statement and, if there are, its checked receipt and checked checkpoint, it says that all their signatures are post-quantum, or names the parts that are not: `statement`, `certificates`, `receipt`, `checkpoint`, `witnesses`. The certificates are named if the statement was checked with them and one below the trusted one has a classical signature. The checkpoint is named unless a line of type `h'06'` by a given key of the log verified. The witnesses are named if cosignatures of type `h'06'` alone do not satisfy the quorum; with `quorum none` they never are. A receipt for another entry than the statement's MUST be an error, `proof`, and not an answer. | Own (D19) | Every mix of statement, receipt and checkpoint; a quorum met only together with type `h'04'`; a receipt of another entry, if the types let one be given at all |
| LIB-283 | The documentation of LIB-281 MUST say that the answer is about signatures only. It does not say that the checkpoint covers the entry: that takes LIB-431 or a proof file (LIB-532). Nor does it hold for extension lines of a checkpoint, which type `h'06'` does not sign. | Own (D19) | Review |
| LIB-282 | The documentation MUST use the word "post-quantum" together with FIPS 203 or FIPS 204, and MUST NOT promise more: no "quantum-proof", no "quantum-safe". | Own (D19) | A search in CI |

### 3.8 Keys that are somewhere else

A key can be in a key management service, a hardware security module or a smart
card. The message for it is the whole ToBeSigned of section 3.1, not a hash of it:

| `alg` | What the signer does with the message | Signature |
|---|---|---|
| -7, -9 | ECDSA with P-256 over its SHA-256 | `r \|\| s`, 64 bytes |
| -35, -51 | ECDSA with P-384 over its SHA-384 | `r \|\| s`, 96 bytes |
| -19 | Ed25519 of RFC 8032 5.1.6. Not Ed25519ph, not Ed25519ctx | 64 bytes |
| -49, -50 | `ML-DSA.Sign`, algorithm 2 of FIPS 204, with an empty context. Not `HashML-DSA`. The random value of that algorithm may be there or be zero | 3309 or 4627 bytes |

A signer that takes short messages only can be given the message representative of
FIPS 204, algorithm 7, line 6, for an ML-DSA key. It is 64 bytes, and the signature
is the same as over the message:

```text
SHAKE256(SHAKE256(public key, 64) || h'0000' || ToBeSigned, 64)
```

The first `h'00'` stands for pure ML-DSA, the second for the length of the empty
context. The public key is the raw one, 1952 or 2592 bytes.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-290 | The library MUST have an interface that a caller implements for such a key: it names the public key, and signs a message with an algorithm. It MUST be there without the feature `signer`. A private key of that feature MUST be one too. The library itself MUST NOT start a process or open a connection for it. | Own (D14, D20) | Own test: every algorithm; build without the feature |
| LIB-291 | A signature that comes through this interface MUST be checked with the public key before a statement or a receipt is made with it; else `signature`. A key that is not one for the algorithm is `key`, and so is another one than the key that is named: that of the receipt, or the one given to a statement for its `kid`. The signer MUST NOT be asked then. A `kid` that the caller chose itself, and certificates, are not compared; the documentation MUST say so. | Own (D20) | Own test: another key, one that is not named, a signed hash, a wrong length |
| LIB-292 | The library MUST be able to turn the DER form of an ECDSA signature (RFC 3279 2.2.3) into `r \|\| s`, because most devices give that one. It MUST take one form only for each signature: shortest lengths, no zero that is not needed, nothing after it, r and s neither 0 nor negative nor longer than the curve's numbers. LIB-210 stays as it is: nothing else takes DER. | Own (D20) | Own test; signatures of another library |

### 3.9 Published statements of others

What the library does with the statements in the
[examples of the working group](https://github.com/ietf-wg-scitt/examples/tree/727ee03d86fa2c2ca8c534584b870235a1b252df),
in the tests of
[scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger/tree/5eb9008d7e1e73cd16bfcbea6dcd682d245e0431/test),
[scitt-verifier](https://github.com/microsoft/scitt-verifier/tree/bbf04188747251a73dc11802002cd2682d75b037/corpus/fixtures)
and
[CoseSignTool](https://github.com/microsoft/CoseSignTool/tree/a511d480e1f5c12786bd836a279e2812c5a06fd1).
`interop/tests/public_statements.rs` checks each of them, with the signature under
the key of its first certificate. No path of certificates is checked there.

| Statement | COSE level | SCITT level |
|---|---|---|
| The example of the working group, also with one and with two receipts; `uvm_0.2.10`; `manifest.spdx.json.sha384.digest`: PS384 and a tagged `iat` | The signature verifies | `claims`: LIB-238 |
| `cts-hashv-cwtclaims-b64url`: PS256 and a tagged `iat` | The signature verifies | `claims`: LIB-238 |
| `UnitTestSignatureWithCRL`: no CWT claims | The signature verifies | `claims`: LIB-225 |
| `css-attested-cosesign1-*`, four: the key is in a header of their own, which `crit` names | `critical`: LIB-224 | `critical` |
| `proofbundle-s1` to `-s3`: a length not in its shortest form | `encoding`: LIB-102 | `encoding` |
| `nested-sign1`: a COSE_Sign1 with its tag in a header | `encoding`: LIB-104 | `encoding` |
| `cosesign1tool-scitt-a3be7e5`, `proofbundle-s0`, `1227.572226`, `hash-envelope`, `cbor-header`, `transparent-statement` | The signature verifies | Accepted |

The last three kinds of refusal stay. A critical header that is not understood MUST
stop the reader (9052 3.1), and a second encoding of one statement would give it a
second entry.

### 3.10 Certificates of issuers

A statement can carry the certificate of its issuer. One function checks the path
from it to a certificate that the caller trusts, at a time that the caller names,
and then the signature of the statement with the key of the first certificate. The
trusted one can be a root, or an issuing certificate below it. The path validation
is that of 5280 6.1, done by [rustls-webpki](https://crates.io/crates/rustls-webpki);
each row says where it stops short of what 5280 lets a caller do.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-801 | The certificates MUST be in the order of the path, the issuer's first, and each MUST be part of it; else `chain`. The trusted one MAY be the last, and none MAY come after it. At most 8 are looked at, with at most 6 issuing ones below the trusted one. | 9360 2 (order: SHOULD); the rest: Own (D21) | `wrong-order`, `wrong-order-3`, `issuing-first`, `foreign`, `twice`, `above-the-trusted`, `too-many`, `too-deep`, `eight` |
| LIB-802 | The path MUST lead to a trusted certificate by names and by signatures; else `chain`. If several have that name, any one with which the whole path is good is enough: a root can be renewed with a new key or with the same. | 5280 6.1.3 | `other-root`, `root-of-same-name`, `no-root`, `own-root`, `missing-link`, `changed`, `renewed-root`, `renewed-same-key` |
| LIB-803 | The time MUST lie within the dates of every certificate, both ends included, and also of the trusted one; else `certificate-time`. | 5280 6.1.3; the trusted one: Own | `expired`, `not-yet-valid`, `issuing-expired`, `root-expired`, `root-expired-same-key`, `root-not-yet-valid`, `first-second`, `last-second` |
| LIB-804 | Every certificate but the first MUST have basic constraints with `cA` true, and the first MUST NOT. Every path length MUST be kept, that of the trusted one included. | 5280 6.1.4; the trusted one: Own | `no-ca-flag`, `no-basic-constraints`, `leaf-is-ca`, `path-length`, `root-path-length`, `path-length-0` |
| LIB-805 | A key usage that is present MUST have `keyCertSign` in an issuing certificate, and `digitalSignature` or `nonRepudiation` in the first. | 5280 4.2.1.3, 6.1.4 | `no-cert-sign`, `key-usage`, `no-usage`, `non-repudiation` |
| LIB-806 | An extended key usage that is present in any certificate of the path MUST name code signing (1.3.6.1.5.5.7.3.3). `anyExtendedKeyUsage` does not count. If the caller names purposes, each that is present MUST name one of those instead, and the first certificate MUST have the extension. | 5280 4.2.1 (extended key usage) for the first; the rest: Own (D21) | `server-purpose`, `any-purpose`, `issuing-purpose`, `root-purpose`, `vendor-purpose`, `other-purpose`, `purpose-missing`, `named-purpose`, `two-purposes` |
| LIB-807 | A critical extension that is not understood MUST be refused as `chain`. So MUST name constraints of any form, critical or not, in an issuing or the trusted certificate, as long as LIB-809 is on: they are not evaluated for a URI, so the authority that they are to hold could name any issuer. With LIB-809 off, those on URI and directory names MUST still be refused, and the others are evaluated. The documentation MUST say that **every authority under a trusted certificate can name any issuer for which that certificate is trusted**. | 5280 4.2, 6.1.4; the constraints: Own (D21) | `critical`, `issuing-critical`, `not-critical`, `uri-constraint`, `uri-excluded`, `dns-constraint`, `dns-constraint-below`, `directory-constraint`; without LIB-809 `dns-constraint-kept`, `dns-constraint-broken`, `uri-excluded-name-off`, `directory-constraint-name-off` |
| LIB-808 | Certificates MUST be signed with ML-DSA-65 or ML-DSA-87 (FIPS 204). If the caller allows classical ones, also with ECDSA (P-256 with SHA-256, P-384 with SHA-384), Ed25519, or RSA with PKCS #1 v1.5 and SHA-256, SHA-384 or SHA-512. The signature on the trusted certificate itself is not checked and does not count. | 9881; the choice: Own (D19) | `ml-dsa-87`, `classical`, `classical-root-alone`, `es256`, `es384`, `ed25519`, `rsa-sha256`, `rsa-sha1`, `p256-sha512`, `ml-dsa-44`, `classical-issuing`, `classical-above-trusted` |
| LIB-809 | The first certificate MUST have `iss` among its alternative names as a URI, byte for byte; else `certificate-name`. The common name does not count. The caller MAY turn this off, and the documentation MUST say that everybody with a certificate under the trusted one can then speak as the issuer. | Own (D21): 9943 leaves it open | `wrong-name`, `name-with-slash`, `common-name`, `dns-name`, `two-names`, `name-not-asked` |
| LIB-810 | Certificates that nobody signed to be those of the statement MUST be refused as `chain`: they have to be in the protected header, or be bound by `x5t`. | 9360 2 | `unbound`, `hash-binds-unprotected`, `with-hash` |
| LIB-811 | Revocation is not checked, and the documentation MUST say so. | Own (D11) | Review |
| LIB-812 | The number and the order of the certificates, the type of the first key, the name of the issuer, the dates, the constraints and the uses of the keys MUST be checked before any signature, because everybody can send certificates. | Own | `name-before-signature`, `dates-before-signature`, `usage-before-signature` |

The cases are in `certificates.json`, which OpenSSL makes.

## 4. Entries and the tree

### 4.1 What is hashed

```text
R     = h'd284' || bstr(protected) || h'a0' || bstr(payload) || bstr(signature)
entry = H(R)              32 bytes; in text, 64 lowercase hexadecimal digits
leaf  = H(h'00' || entry)
```

R is the statement with an empty unprotected header, the **registered form**.
A payload of `null` is written `h'f6'` in place of `bstr(payload)`.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-301 | The library MUST compute R from any statement it can read, by replacing the unprotected header and nothing else. | 9943 6.3 | `transparent-form` |
| LIB-302 | `entry` MUST be the SHA-256 of R, and not R itself. | Own (D2) | `entry` in every case |
| LIB-303 | The tree functions MUST take the entry as a byte string of any length, so that receipts of logs with another entry rule can be checked. | Own (D2) | scitt-cose vectors |
| LIB-304 | The documentation MUST say that an ECDSA statement has a second valid signature, `(r, n - s)`, that anybody can compute and that gives another entry. The library MUST NOT treat the two as one. It MUST also say that anybody can replace the payload of any statement with `null`: that is another entry, and the signature still verifies with the payload given apart. An entry names bytes, not what was said. | Own (D2) | `detached`; own test |

### 4.2 Tree

The tree is that of 9162 2.1 with SHA-256: `H()` for no leaves, `H(h'00' ||
entry)` for a leaf, `H(h'01' || left || right)` for a node; the left part holds
the largest power of two smaller than the number of leaves.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-310 | Roots MUST equal the definition for every size, the empty tree included. | 9162 2.1.1 | `tree.json` `roots` |
| LIB-311 | Appending MUST be possible while holding only the roots of the complete subtrees, one hash for each 1 bit of the size. That state MUST be savable and loadable, and a state with the wrong number of hashes for its size refused. | 9162 2.1.2 | Every size from 0 to 1000 against the definition |
| LIB-312 | Inclusion and consistency proofs MUST be computable from a caller's function that returns the hash of a complete subtree, named by level and index. The library MUST say which hashes it needs and read no others. | 9162 2.1.3.1, 2.1.4.1; interface: Own (D14) | `tree.json` `inclusion`, `consistency` |
| LIB-313 | Checking an inclusion proof MUST follow the steps of 9162 2.1.3.2. An index not below the size, a hash that is not 32 bytes, or a path of another length than the size and index require is `proof`. | 9162 2.1.3.2 | `index-equals-size`, `path-too-short`, `path-too-long`, `path-hash-31` |
| LIB-314 | Checking a consistency proof MUST follow 9162 2.1.4.2 for `0 < first < second`. For `first = second` the path MUST be empty and the roots equal. For `first = 0` the path MUST be empty and the first root `H()`. `first > second` is refused. | 9162 2.1.4; the two edges: [C2SP tlog-witness][witness] | `consistency`; own test |
| LIB-315 | Sizes MUST be at most 2^63-1, so an inclusion path has at most 63 hashes. | LIB-104; [C2SP tlog-witness][witness] (63 lines) | Own test |
| LIB-316 | The library MUST give the path and width of a [C2SP tile][tiles] for a level and index, and encode an entry bundle: for each entry two bytes of length, big-endian, then the entry. With the rule of LIB-302 each is `h'0020'` and 32 bytes. | [C2SP tlog-tiles][tiles] | `tile_paths`, `tiles_at_size_1000` |

## 5. Receipts

### 5.1 Form

A receipt is a COSE_Sign1 with tag 18. Its payload is `null`; the signature
is over the tree's root as the payload (9942 5.2.1).

```text
receipt = 18([ bstr(protected), {396: {-1: [proof, ...]}}, null, signature ])
proof   = bstr( [tree-size, leaf-index, [hash, ...]] )
ToBeSigned = h'846a5369676e617475726531' || bstr(protected) || h'40' || h'5820' || root
```

The protected header of a receipt the library **writes**, in this order:

| Label | Value |
|---|---|
| 1 | Algorithm |
| 4 | Thumbprint of the log's receipt key, 32 bytes |
| 15 | `{1: the log's name, 2: the statement's sub, 6: time of registration}` |
| 395 | 1, for RFC9162_SHA256 |

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-401 | A receipt written MUST have exactly these headers and one inclusion proof. | 9942 5.2, 9943 6 and 7; choice: Own | `es256`, `ed25519`, byte for byte for Ed25519 |
| LIB-402 | Writing a receipt for a tree of size 1 MUST be refused. 9942 as published requires at least one hash in the path; [erratum 9386](https://www.rfc-editor.org/errata/eid9386), reported and not verified, would allow none. | 9942 5.2 | Own test |
| LIB-403 | Signing MUST work as in LIB-209. | Own (D14) | Own test |

### 5.2 Checking

The caller gives the receipt, the entry, and what is trusted: a set of public
keys, and optionally the log's name.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-410 | The item MUST be tag 18 around an array of four, with a map as the unprotected header. | 9942 4.3 | `untagged` |
| LIB-411 | The payload MUST be `null`. An attached payload MUST be refused, also when it is the root. | 9942 4.4 (SHOULD); MUST: Own | `attached-root`, `attached-empty` |
| LIB-412 | 1 and 395 MUST be in the protected header, both integers. | 9942 5.2.1 | `no-alg`, `no-vds`, `alg-unprotected`, `vds-unprotected` |
| LIB-413 | 395 MUST be 1. Any other value is `unsupported`, except as in section 5.4. | 9942 5.1 | `unknown-vds` |
| LIB-414 | `crit` as in LIB-224, but the labels understood are 1, 15 and 395. | 9052 3.1 | `crit-unknown` |
| LIB-415 | 396 MUST be in the unprotected header: a map whose only key is -1, with an array of 1 to 16 byte strings. More is `limit`; without 396 the result is `header`. | 9942 5.2.1; 16: Own | `vdp-protected`, `no-proofs`, `proof-not-wrapped`, `extra-proof-type` |
| LIB-416 | Each proof MUST decode, on its own under section 2, to an array of size, index and an array of hashes, and MUST pass LIB-313, also after one that verifies. | 9942 5.2 | `second-proof-bad`, `size-zero`, `path-not-array` |
| LIB-417 | An empty path MUST be accepted for size 1 and index 0. | 9162 2.1.3.1, erratum 9386 | `single-entry` |
| LIB-418 | For each proof the root MUST be computed from the entry. The receipt is valid when the signature verifies over at least one of these roots. The result names that proof. If none verifies, the result is `signature`, also when another key with the same `kid` is of the wrong type, whatever the order of the keys. | 9942 5.2.1 | `two-proofs`, `last-of-7`, `two-entries`, `changed-path`, `wrong-index`, `wrong-key`, `statement-bytes-entry` |
| LIB-419 | `kid`, if present, MUST be a byte string. With a key set, only keys with that `kid` are tried, all of them; without a `kid`, or without a match, the result is `key`. A caller MAY instead give one single key, which is used whatever the `kid`. | 9052 3.1 | `kid-text`; own test |
| LIB-420 | Algorithms and keys as in section 3.5. The statement and its receipt can have different ones. | Section 3.5 | `esp256`, `eddsa-polymorphic`, `es384`, `ml-dsa-65`, `ml-dsa-87`, `es256-of-ml-dsa-65`, `unknown-alg` |
| LIB-421 | If the caller gave the log's name, `iss` in the receipt MUST be present and equal, byte for byte. If not, the result is `issuer`. | 9943 5.1, 7.1 | Own test |
| LIB-422 | CWT claims, if present, MUST be a map; in it `iss` and `sub`, if present, MUST be text and `iat` an integer not below 0. A wrong type is `claims`. If the map, `iss`, `sub` or `iat` is absent, the check MUST NOT fail for that reason; the result says which are absent. 9943 6 requires `iss` and `sub`, 9942 does not, and receipts without them are in use. | 9943 6; Own | `no-claims`, `iat-only`, `iss-not-text` |
| LIB-423 | Unknown unprotected labels MUST be ignored. Nothing read from the unprotected header may be reported as signed. | 9052 3 | `unknown-unprotected` |
| LIB-424 | The result of a successful check MUST hold the entry it was made for. | Own | Compile-time |
| LIB-425 | Given a statement whose signature was checked, the library MUST check the receipt for its entry, and say whether `sub` in the receipt is equal to the statement's, different, or absent. A difference is not an error: 9942 does not ask for equality. | Own | Own test |

### 5.3 What the result says

| Returned | Proven by | Meaning |
|---|---|---|
| Valid | Signature over the computed root | The holder of this key signed a tree that contains this entry |
| Key used | - | Which of the caller's keys |
| `iss`, `sub`, `iat` | Signature | The log says so. `iat` is the log's own clock |
| Root | Signature | For comparison with a checkpoint |
| Size and index | **Nothing** | Unsigned hints, until LIB-431 |

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-430 | Size and index MUST be returned as unproven, in a type or name that says so. | [erratum 9316](https://www.rfc-editor.org/errata/eid9316), reported | `size-edited` |
| LIB-431 | Given a checkpoint of the same log that the caller has checked (section 6), the library MUST report the **size** as proven if the checkpoint's root equals the receipt's root and its size the stated size. If the roots are equal and the sizes are not, the result is `proof`. If the roots differ, the size stays unproven: that is no fault. | Erratum 9316 | `es256` and `size-edited` with a checkpoint of size 7 |
| LIB-432 | It MUST report the **index** as proven only if the size is, and at every step of the path the hash given differs from the hash computed. | Own; see below | `es256`; own test with two equal entries |
| LIB-433 | The documentation of the function MUST list what a valid receipt does not show: that the statement is true; that the issuer's signature was checked by the caller; that the log shows the same tree to everybody; that no newer statement exists; when the entry was made, beyond the log's word. | 9943 9.2, 9.7 | Review |

**Why LIB-432 is enough.** For a fixed size each index has its own sequence of
left and right turns. Suppose the same path leads from one entry to the same
root by two different sequences. Take the turn nearest the root where they
differ: there `H(01 || p || a)` equals `H(01 || b || p)`, so, unless SHA-256 has
a collision, `a = p`. A path in which this never happens has one index only.

### 5.4 Receipts of scitt-ccf-ledger

Optional, behind the build feature `ccf`: tree type 2 of
[draft-ietf-scitt-receipts-ccf-profile-08][ccf]. The number is requested from
IANA and not assigned, so a later version can read other
receipts with this feature.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-440 | Before a hash is computed, each proof MUST be checked: a map with exactly the keys 1 and 2; the leaf an array of 32 bytes, text of 1 to 1024 bytes, 32 bytes; the path an array of pairs of a boolean and 32 bytes. Without the length checks a proof can be forged. | CCF profile 3.2 | `ccf.json`: `path-hash-*`, `internal-hash-*`, `evidence-*`, `leaf-of-4`, `step-of-3`, `side-integer`, `proof-*`, `rfc9162-proof` |
| LIB-441 | The third part of the leaf MUST equal `entry` of LIB-302, computed from the caller's statement; else `proof`. The result states no index and no size: the proof holds neither. | CCF profile 2.2 and 3 | `other-entry`; scitt-cose `valid-ccf-vds2` |
| LIB-442 | All proofs MUST give the same root; else `proof`. A consistency proof (-2) in the receipt is `unsupported`. LIB-410 to LIB-412, LIB-414 and LIB-419 to LIB-424 hold here too. | CCF profile 5; -2: Own | `proof-twice`, `roots-differ`, `consistency`, `attached-root` |
| LIB-443 | Algorithms as in section 3.5; the receipts seen use -35. | 9053 2.1 | scitt-cose `valid-ccf-vds2` |

### 5.5 The vectors of scitt-cose, case by case

Results expected from this specification for the files at the commit linked
above, checked with the same program:

| Set | Expected |
|---|---|
| `cll-receipt`, 90 cases | The same verdict in every case |
| `receipt-v1`, 18 cases | The same verdict in every case |
| `v1`, receipts, 8 cases | The same verdict; `valid-ccf-vds2` only with the feature of 5.4, else `unsupported` |
| `v1`, statements, 8 cases | The same verdict at the COSE level. The entry of LIB-302 equals `leaf_entry` for the seven intact statements |
| `statement-encoding`, 69 cases, COSE level | All that are refused there are refused here. Of those accepted there, 18 are refused here on purpose: see below |

The 62 cases of the
[draft on statement identification](https://datatracker.ietf.org/doc/html/draft-gruszka-scitt-statement-identification-07)
have other results here in three places:

| Case | Here | Why |
|---|---|---|
| C7, C22 | Not run | They sign over external data. The library always takes it as empty, as section 3.1 says |
| C19 | The signature verifies | Its R is the neutral element, which that draft refuses. The equation of RFC 8032 holds, and only the holder of the key can make such a signature |

Of the scitt-cose cases that are refused here and accepted there:

| Refused here only | Because of |
|---|---|
| `float16`, `float64-shortest`, `nan16-payload`, `nan16-keys-twice`, `undefined`, `simple-32`, `keys-simple-and-float` | LIB-104 |
| `go-only-array-key`, `go-only-map-key`, `go-only-null-and-undefined-keys` | LIB-105 |
| `nested-16`, `nested-31`, `outer-unprotected-nested-30` | LIB-107 |
| `array-131072-*`, `map-131072-*` (four) | Size limit of 65,536 bytes for a statement read (section 8) |
| `outer-unsorted-unprotected` | LIB-222: label 99 is in both headers |

---

## 6. Checkpoints and cosignatures

Text formats of C2SP: [signed-note][note] v1.1.0, [tlog-checkpoint][cp]
v1.1.0, [tlog-cosignature][cosig] v1.1.0, [tlog-policy][pol] and
[tlog-proof][tp] (both without a released version). `LF` is the byte `h'0a'`;
base64 is the standard alphabet with padding.

### 6.1 Form

```text
body      = origin LF size LF base64(root) LF        size in decimal
note      = body LF signature-line...
line      = h'e28094' " " name " " base64(key-id || signature) LF
key-id    = first 4 bytes of H(name LF type || public key)
```

| Type | Who signs | Signature field | Signed bytes |
|---|---|---|---|
| `h'01'` | The log, Ed25519 | 64 bytes | `body` |
| `h'04'` | A witness, Ed25519 | time (8 bytes, big-endian, seconds since 1970), 64 bytes | `"cosignature/v1" LF "time " time LF body` |
| `h'06'` | A witness or the log, ML-DSA-44 | time, 2420 bytes | The structure below |

For type `h'06'` the signed bytes are, with an empty ML-DSA context, all
numbers in 8 bytes, big-endian:

```text
"subtree/v1" LF h'00' || length of name (1 byte) || name || time
  || length of origin (1 byte) || origin || 0 || size || root
```

A key is written `name+hex(key-id)+base64(type || public key)`, called a key
line here.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-501 | The library MUST write checkpoints with exactly three lines of text and one or two signature lines, of type `h'06'`, `h'01'` or both, for the keys the caller has. The name in each is the origin. | tlog-checkpoint; no extension lines: its advice, as a rule: Own | `log-only`, `log-signs-twice`, `log-ml-dsa-only`, byte for byte |
| LIB-502 | An origin or key name MUST be 1 to 255 bytes of UTF-8 without `+`, Unicode spaces or control characters. | tlog-cosignature | Own test |
| LIB-503 | When reading: valid UTF-8; no byte below `h'20'` but LF; the last byte LF; text and signatures split at the last empty line; at least one signature line, and every one of the form above; size without leading zeros and at most 2^63-1; the root 32 bytes, and `H()` if the size is 0; base64 canonical. Else `note`. | signed-note, tlog-checkpoint, tlog-witness | `empty-log-other-root`, `leading-zero`, `no-blank-line`, `no-final-newline`, `carriage-return`, `root-31-bytes`, `root-not-canonical` |
| LIB-504 | Extension lines MUST be accepted when reading, returned as unverified text, and included in the signed bytes. | tlog-checkpoint | `extension-line` |
| LIB-505 | Two signature lines with the same name and key id MUST be refused: `note`. | tlog-checkpoint | `same-signature-twice` |
| LIB-506 | Signatures of unknown keys MUST be ignored. A signature line whose name and key id are those of a known key and that does not verify MUST make the whole note invalid: `signature`. | signed-note | `unknown-signer`, `bad-cosignature`, `bad-ml-dsa-cosignature` |
| LIB-507 | The caller gives one or more key lines of the log, and those of the witnesses. The origin MUST be compared first; another one is `issuer`. At least one line by a given key of the log MUST be there, and every line by a given key MUST verify; else the result is `signature`. The result MUST say which of them signed, so that a caller who trusts only the ML-DSA key gives only that one: with both given, a line by the Ed25519 key alone is enough. | tlog-checkpoint | `other-origin`, `no-log-signature`, `wrong-signature`, `log-signs-twice` |
| LIB-508 | The result MUST list each witness whose cosignature verified, with its time. Two key lines with the same public key MUST NOT count as two witnesses. | tlog-cosignature, tlog-policy | `two-witnesses`, `ml-dsa-witness`; own test |
| LIB-509 | A key line MUST be refused if its key id is not the one computed from its name, type and key: `key`, as for every other wrong form. A type that the library does not have is `unsupported`. Both hold in a tlog-policy file too. | signed-note (recommended id); as a condition: Own | Own test |
| LIB-510 | At least 16 signature lines MUST be accepted; more than 64, or a note over 262,144 bytes, is `limit`. | signed-note (16); upper bounds: Own | Own test |
| LIB-511 | Types `h'04'` and `h'06'` MUST both be supported for witnesses, without a build feature. | tlog-cosignature; Own (D17) | `ml-dsa-witness` |

### 6.2 Quorum

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-520 | The library MUST read a tlog-policy file: `log`, `witness`, `group` with a number, `any` or `all`, one `quorum`, comments and empty lines; names defined before they are used; no name as a member of a group more than once in the whole file, so that no witness counts in two ways; no key twice, and no two keys with the same name and key id, because a signature line cannot tell them apart. Up to 32 logs, witnesses and groups each; more is `limit`. A key line is refused as in LIB-509, and any other wrong form as `note`. | tlog-policy | `policy_2_of_3`; own tests |
| LIB-521 | It MUST say whether the witnesses of LIB-508 satisfy the quorum. | tlog-policy | `quorum` in `checkpoint.json` |
| LIB-522 | A checkpoint without a satisfied quorum MUST NOT be returned under the same type as one with it. | Own (D4) | Compile-time |
| LIB-523 | The documentation MUST say: with k of n required, 2k - n dishonest witnesses are enough to hide a second log, and none is needed if 2k is not more than n. | Own (D4) | Review |
| LIB-524 | The library MUST say how many dishonest witnesses a second log needs: the smallest number of witnesses that two sets have in common if each satisfies the quorum. For k of n that is 2k - n, or 0. Key lines with the same name are one witness here, because one operator has them. For a quorum in which each name of a key line is there once, with groups of any depth, it MUST know the number. If two witnesses have the same name, and there are more than 10 names, it MAY say that it does not. | LIB-523; Own | k of n; groups of groups; both ways to count agree |

### 6.3 Two checkpoints, proof files, witnesses

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-530 | Given two valid checkpoints of one origin and a consistency path, the library MUST answer: the same, the second extends the first, or `proof` if the path does not show it. | LIB-314 | `add_checkpoint_request` |
| LIB-531 | Two valid checkpoints of one origin with the same size and different roots are `fork`. The result MUST hold both notes, so that they can be shown to others. A failed path alone MUST NOT be called a fork: the path may be wrong. | tlog-checkpoint; Own | Own test |
| LIB-532 | The library MUST write and read a tlog-proof file and check it from an entry, the log's key and a policy. An unsatisfied policy is `quorum`. Its index and size are then proven as in LIB-431 and LIB-432. `extra` MUST be returned as unverified. | tlog-proof | `tlog_proof`, byte for byte |
| LIB-533 | It MUST write the body of a witness's `add-checkpoint` request, read its answer (signature lines), and read the size in a 409 answer. | tlog-witness | `add_checkpoint_request`, byte for byte |
| LIB-534 | The library MUST hold the decision of a witness, without input or output. It takes the known logs with their key lines, the last cosigned checkpoint of the log, the body of a request and the time. It gives a refusal with the status and body of section 21.2, or the new state and what is to be cosigned. | tlog-witness; Own (D14) | `witness.json` |
| LIB-535 | A new state MUST come only from that decision. A state that is read again MUST carry a valid signature by a key of the log that counts (WIT-102) and a valid cosignature of the witness itself. The errors MUST tell apart that the log did not sign, that the witness did not sign, and that a signature in the name of the witness is false. A log never cosigned MUST have a function of its own, so that a state that cannot be read is not taken for none. A checkpoint that somebody serves (WIT-107) MUST be read as another type than a state. The answer MUST be given out only after the caller has said that the new state is stored, and MUST NOT show in debug output before. While a new state is not stored, no other request for the log can be decided on the same state. | tlog-witness ("MUST persist the new checkpoint before responding"); the form: Own | Own tests. For the last sentence: two examples in the documentation with the same lines in another order. The one that decides one request after the other compiles, the one that decides both at once does not. The stable toolchain does not check which error it is |
| LIB-536 | If the log signed the checkpoint of a refused request, and it has the size of the last cosigned one and another root, the refusal MUST hold both notes as a fork (LIB-531), also when the answer is 409. The exception is size 0, see section 21.2. If the checkpoint is larger than the last one and the proof does not lead to it, the refusal MUST hold it, and MUST NOT call it a fork. The notes hold the signatures of the log that count (WIT-102) and the witness's own. Cosignatures of other witnesses are left out, because the witness cannot check them. | tlog-witness ("MAY log the request"); Own | `evidence` in `witness.json` |

## 7. The client

One value holds one registration. It does nothing by itself: the caller
passes in what happened and gets back one action. Section 7 is the whole
behaviour; `client.json` holds 30 complete runs.

### 7.1 Interface

| Event in | With |
|---|---|
| Start | - |
| Timer | The wait asked for is over |
| Response | Status, headers, body |
| Error | No complete response came |

Every event also carries the time since the start, the time of day as a time
since 1970, both finer than a second, and one random byte.

| Action out | With |
|---|---|
| Send | Method, URL, headers, body, the time left until the deadline, and the most bytes of the answer to read: one more than the limit, so that a cut answer is known to be too long |
| Wait | Milliseconds |
| End | An outcome, below |

| Outcome | Means | The caller can |
|---|---|---|
| `registered` | A receipt came. It is **not checked** | Check it (section 5) |
| `pending` | Accepted; time or polls ran out | Resume later from the location |
| `refused` | The service said no to the statement | Read the problem, change the statement |
| `failed` | Accepted, and then not registered | Read the problem |
| `not-registered` | Every attempt was turned away before processing | Try later |
| `unknown` | An attempt may or may not have registered | Look up the entry, or send again |
| `not-available` | Only when an algorithm was asked for (LIB-616): the service gave no receipt under it | Use the other receipt, if one is given |
| `protocol` | The answer breaks SCRAPI | Report it; reason `no-location`, `location-origin`, `not-a-receipt` or `status` |

`pending`, `not-registered` and `unknown` carry the last problem the service
sent, if there was one (LIB-631 applies to its text).

### 7.2 Requests

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-601 | The library MUST NOT open sockets or files, read a clock, or draw random numbers. Only the feature `signer` draws them, from the cryptographic library. | Own (D14) | Review; the crate has no such dependency |
| LIB-602 | The base URL MUST be `https`; `http` only if the caller allows it by name. The client library MUST then take it for a loopback address only (127.0.0.0/8, `::1` and their IPv4-mapped form), and for `localhost` only if every address of the name is one. It MUST connect to an address that it checked, without asking for the name again, and MUST NOT follow a redirect. User information, query and fragment MUST be refused. A path is kept. | SCRAPI 4.4.1.2; Own | `base-path`; own test |
| LIB-603 | Registration MUST be `POST <base>/entries` with `Content-Type: application/cose`, `Accept: application/cose`, and the statement as the body, unchanged at each attempt. | SCRAPI 2.3 | All runs |
| LIB-604 | Before the first request the statement MUST pass the SCITT level of section 3.3. It MUST pass the profile of section 3.4 too, unless the caller turns that off. | Own (D3) | Own test |
| LIB-605 | A poll MUST be `GET <location>` with `Accept: application/cose` and no body. | SCRAPI 2.4 | All runs |
| LIB-606 | The caller MUST be told, in the documentation, not to follow redirects by itself. | LIB-611 | Review |

### 7.3 Answers

To the `POST`:

| Answer | Then |
|---|---|
| 201, 200 | `registered`, if there is a body and the content type is absent, `application/cose` or `application/scitt-receipt+cose`; else `protocol` |
| 202 | Take the location and poll. Without one: `protocol` |
| 429, 503 | Wait, send again |
| 408, other 5xx, error | In doubt. With the option *repeatable*: wait, send again. Without: `unknown` |
| Other 4xx | `refused` |
| Anything else | `protocol` |

To a `GET`:

| Answer | Then |
|---|---|
| 200 | As 201 above |
| 204, 202 | Wait, poll again |
| 408, 429, 5xx, error | Wait, poll again |
| Other 4xx | `failed` |
| Anything else | `protocol` |

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-610 | The tables MUST be followed. | SCRAPI 2, 2.3, 2.4, 5.1; RFC 9110 9.2.2 | All runs |
| LIB-611 | The location MUST be resolved against the request's URL and MUST have the scheme, host (without regard to case) and port of the base URL, and no user information. If not, the result is `protocol` after a 202, and after a 201 or 200 the receipt is returned without a location. So a credential of the caller never goes to another host. | RFC 9110 10.2.2; Own | `location-*`, `created-elsewhere` |
| LIB-612 | *Repeatable* MUST be off by default. It says that the service gives the same entry for the same bytes. scitt-server does; SCRAPI does not promise it. | RFC 9110 9.2.2 | `post-lost`, `post-lost-repeatable`, `post-500` |
| LIB-613 | If one attempt was in doubt, a run that ends without an answer MUST end as `unknown`, not `not-registered`. | Own | `lost-then-busy` |
| LIB-614 | An option for SCRAPI revision 09 MUST be off by default. With it, 303 to a `POST` counts as 202, and 302 to a `GET` as 204. scitt-ccf-ledger needs it, and at the version read (`5eb9008`) also the parameter `api-version=2026-03-26` in the query of every request. The library does not add that parameter; the documentation MUST say that the program which sends the requests has to. | Own (D14) | `draft-09`, `redirect-not-followed` |
| LIB-615 | A run MUST be able to start from a location kept earlier. | SCRAPI 2.4 | `resumed` |
| LIB-616 | A run that starts from a location MUST be able to ask for a receipt of a given algorithm. Each `GET` then has `alg=N` at the end of the query: other parts of the query stay as they are, and an `alg` already there is replaced. Registration itself does not change: the receipt of a 201 is under the service's first key, and another one is always a separate `GET`. Asking for -37 or -257 is `unsupported`, and nothing is sent: no receipt is signed with RSA. | Own (D18) | `given`, `query-kept`, `alg-replaced` |
| LIB-617 | In such a run the client MUST read the receipt that comes, without checking its signature, and compare its `alg` with the one asked for. Reading means section 2, the size limit, LIB-410 to LIB-412 and LIB-414; the tree type (LIB-413) is judged only when the receipt is checked. If it differs, the outcome is `not-available` and holds the receipt and its `alg`: a service that does not know `alg` may ignore it. What cannot be read is `protocol`, `not-a-receipt`. The type of the receipt says in every outcome that it is unchecked. | Own (D18) | `ignored`, `unreadable`, `not-strict`, `other-tree` |
| LIB-618 | In such a run a 4xx other than 408 and 429 MUST end as `not-available` with the problem, not as `failed`: it says nothing about whether the entry is registered. The documentation MUST say so, and that a caller who needs to know asks again without an algorithm. | Own (D18) | `no-such-key`, `refused` |
| LIB-619 | The location in an outcome MUST be the one the run started from, without the `alg` that the client added, so that it can be kept and used for any receipt. | Own (D18) | Every case |

### 7.4 Waiting

```text
full = min(250 * 2^n, 30000) ms     n = number of waits before this one
wait = floor(full / 2) + floor(full * random / 510)     random = 0..255
```

n starts again at 0 when polling begins.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-620 | Without a usable `Retry-After` the wait MUST be the one above. | SCRAPI 5.1 (backoff with jitter); numbers: Own | `accepted-then-receipt`, `jitter-lowest` |
| LIB-621 | `Retry-After` MUST be used instead when it is a number of seconds or an HTTP date; a date in the past is 0. Anything else is ignored. A number too large for the type MUST count as past the deadline. | SCRAPI 5.1, RFC 9110 10.2.3 | `retry-after-*` |
| LIB-622 | There MUST be a deadline, 60 seconds by default. If a wait would reach it, the run ends at once. | SCRAPI 5.1; number: Own | `retry-after-past-deadline` |
| LIB-623 | At most 4 `POST` and 16 `GET` by default. | SCRAPI 5.1 (a cap); numbers: Own | `busy-four-times`, `sixteen-polls` |

### 7.5 Problems and keys

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-630 | `refused` and `failed` MUST carry the status and, if the body is a map of RFC 9290, title (-1) and detail (-2), as text or as tag 38 around a language and a text. This is the one place where tag 38 is read; other members are skipped. | SCRAPI 2, [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html) | Own test |
| LIB-631 | If the body is not such a map, its first 200 characters MUST be given instead. Control characters MUST be replaced in all text that comes from the service. | Own | Own test |
| LIB-632 | The library MUST give the request for the key set, `GET /.well-known/scitt-keys` at the root of the host, with `Accept: application/cbor`, and for one key by its `kid` in base64url. | SCRAPI 2.1, 2.2 | Own test |
| LIB-633 | It MUST read a COSE key set: an array of maps. Keys of section 3.5 are read, those of type 2 with both coordinates; others are skipped and counted. A P-256 or P-384 point that is not on its curve is `key`. | 9052 7, 9053 7.1, 9964 3 | `keys.json`, `p256-not-on-curve`, `p256-31-and-33`, `p256-compressed` |
| LIB-634 | A fetched key set MUST have another type than a trusted one, with an explicit step between them. The documentation MUST say that fetching a key from the service that signs with it proves nothing by itself. | 9943 7.1 (the key must be trusted); type: Own | Compile-time |
| LIB-635 | A COSE key with a private part (-4 in types 1 and 2, -3 to -12 in type 3, -2 in type 7) MUST be refused as `key`, in a set too. | 9964 3, 8230 4; types 1 and 2: Own | `p256-private`, `ed25519-private`, `ml-dsa-private`, `rsa-private` |
| LIB-636 | `key_ops` (4), if present, MUST be an array that contains 2 (verify); else `key`. | 9052 7.1, 9053 2.1 and 2.2 | `key-ops-sign`, `key-ops-empty`, `key-ops-not-array` |

## 8. Limits and interface

| Limit | Default |
|---|---|
| Statement read | 65,536 bytes |
| Statement for the hash-only profile | 49,152 bytes |
| Receipt read | 65,536 bytes |
| Problem read | 16,384 bytes |
| Key set read | 4,194,304 bytes, 2,048 keys: a log serves its old keys for ever (SRV-230) |
| One key read | 65,536 bytes |
| Proofs in a receipt | 16 |
| Note read | 262,144 bytes, 64 signatures |
| Request to a witness read | 131,072 bytes, 63 hashes |
| Certificates of a path | 8, each at most 65,535 bytes |

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-701 | Input over a limit MUST be refused as `limit` before it is decoded. A caller MAY set another value. | Own | Own test, one byte over |
| LIB-702 | No input MUST cause a panic, an endless loop, or memory use beyond a fixed multiple of its length. | Own | Fuzzing of each reading function |
| LIB-703 | `unsafe` MUST be forbidden in the crate. | Own | Compile-time |
| LIB-704 | An error MUST carry its category, and a fixed text saying which rule failed. It MUST NOT contain parts of the input. | Own | Own test |
| LIB-705 | Types of `ciborium` and of any cryptographic library MUST NOT be in the public interface. | Own (D10) | Review |
| LIB-706 | Public enums and structs that may grow MUST be `non_exhaustive`. | Own | Review |
| LIB-707 | The crate MUST build with Rust 1.85 and without an async runtime. | Own (D14) | CI |
| LIB-708 | The bytes of every form the library writes are part of its promise from version 1.0 on: a change needs a new major version. | Own | Vectors in CI |

## 9. What this means for test vectors

| File | A conforming library must |
|---|---|
| `statement.json`, `accept` | Read each at the SCITT level; compute the given signed bytes, registered form, entry and leaf; verify under the named key; give the profile's verdict. Writing the same content gives the same bytes, except `map-order` and `transparent-form`, and except ECDSA, ML-DSA and PS256 signatures made with randomness |
| `statement.json`, `reject` | Refuse each with the given category, under `key` if the case names one, else under `reject_key` |
| `tree.json` | Compute every root and path; accept every path; refuse each after any one bit is changed |
| `receipt.json` | As above, each `accept` case with its own `entry`. For `accept`, also return the root, and size and index as unproven |
| `service.json` | For a server: accept or refuse each policy and `keys` statement, and each case of `transitions` (`keys` statements) and `policy_transitions` (policies): the statement `after`, where `before` is in force and is the entry `before_entry`. `<name>` stands for the COSE key of that name in `keys.json`, in base64url |
| `witness.json` | For a witness with the key line `witness`: begin each of `runs` without a state, with the key lines `logs`, and give each answer in turn. `time` is the clock at that request. For 200 the answer is a cosignature by `witness` with this `time` that verifies; ML-DSA signatures can differ, so `body` is one example. With `again` the answer is byte for byte the last one given with 200. For 409 it is `body`. `evidence` says what the refusal holds: `fork`, `suspect` (LIB-536), or nothing if it is missing |
| `checkpoint.json` | Read and write as given; `accept_ml_dsa` with the key line `log_vkey_ml_dsa` alone; the witnesses and times listed; the quorum as listed; the same categories |
| `keys.json` | Read `keys` and `rsa_keys`, with these thumbprints; refuse each of `reject` with its category |
| `rsa.json` | As `statement.json` |
| `ccf.json` | With the feature of 5.4: verify each `accept` and return its root; refuse each `reject` with its category. `signed_root` marks receipts whose signature is good: only the check itself refuses them |
| `refusals.json` | Refuse each with its category. `statements_accept` is read at the SCITT level; `cose_level` is the result at the COSE level where it differs |
| `client.json` | Give exactly these actions for these events |
| `client-algorithm.json` | The same, for runs that ask for an algorithm (LIB-616 to LIB-619) |
| `list.json` | With the feature of section 24: compute the leaves, root, head, payload and every path of `lists`; give the lines of `removed_from_7` and the same head; read and write each `accept` and check it with its file and key. Refuse `reject_lists` with the line and its category, `reject_proofs` when they are read, and `reject_with_statement`, which are signed by `issuer-ed25519`, when they are checked |
| scitt-cose | Section 5.5 |

A change of one bit in the protected header, payload or signature of an
accepted statement or receipt must make it fail. A change in the unprotected
header of a receipt must make it fail or change only what is reported as
unproven or unsigned.

`generate.py` is a second implementation of the writing side, the tree and the
client. If it and the crate differ, this text decides; if the text does not
decide, the text is wrong and is fixed first.

**Not in the files**, and needed as tests in the crate: everything marked "own
test" above.

---

## Part 2: the server

A receipt and a checkpoint are written by the library as in Part 1. This part
says when, over what, and who may ask.

## 10. Registration

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-101 | The checks MUST be made in this order, and the first that fails gives the answer: length, as far as the head of the request says it; rate limit of the address (SRV-408); media type; SCITT level of section 3.3; profile of section 3.4 with the values of the policy; a policy row for `iss`; its `sub_prefixes`; whether the row takes certificates (SRV-211, SRV-213); the algorithm; the issuer's key; the certificates, in the order of LIB-812; the signature; rate limit of the issuer. The last one comes after the signature because everybody can send a statement in the name of an issuer. | Own; signature and policy checks: 9943 6.3 | One statement for each check that fails it and, as far as possible, all later ones. The rate limit: with SRV-408 |
| SRV-102 | Accepted media types: `application/cose` and `application/scitt-statement+cose`, with or without parameters. | SCRAPI 2.3, 9943 10.1 | Own test |
| SRV-103 | What is stored and hashed MUST be the registered form of section 4.1. Attached receipts (394) are dropped. | 9943 6.3 | `transparent-form` gives the entry of `ed25519-kid` |
| SRV-104 | Nothing outside the statement, the policy and the time MUST decide whether a statement is registered. Addresses and headers may only cause a refusal for that request. Access tokens are not planned (O-10). | SCRAPI 4.4.2.3 | Own test: a good and a refused statement, each with and without headers such as `Authorization` |
| SRV-105 | The policy that counts is the newest in the log at the moment of writing. If it changed since the checks, they MUST be made again. While SRV-207 holds, it cannot change under a running service. | 9943 5.1.1.1 | Own test with a policy change between check and write |
| SRV-106 | The same registered form MUST give the same entry, index and location every time, and never a second entry. | SCRAPI 2.3.1; Own | Own test, also with 100 requests at once, and twice in one batch |
| SRV-107 | A refusal MUST NOT write to the log. | 9943 6.3 | Size unchanged |

## 11. The policy in the log

### 11.1 Service statements

The service's own statements have a JSON payload with label 3
`application/json`, `iss` the log's name, `sub` its origin, `iat`, and `kid`.
They are signed with an **operator key**, which is not needed on the server.

| `type` | Says |
|---|---|
| `policy` | The rules, section 11.2 |
| `keys` | The receipt keys and the checkpoint keys, section 11.3 |
| `removal` | A body was removed, section 17 |
| `override` | The operator let the log go on although nobody confirmed its state, section 16 |
| `successor`, `predecessor` | The log ends, or continues another, section 16 |

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-201 | Entry 0 MUST be a `policy` signed by one of the operator keys it lists. Entry 1 MUST be a `keys` statement. Both MUST be written in one transaction, before the first checkpoint. | 9943 5.1.2, 9.4.3; two entries: LIB-402 | First published size is 2 |
| SRV-202 | A later service statement MUST be signed by an operator key of the policy then in force. | Own (D12) | Refused with another key |
| SRV-203 | Service statements MUST be accepted from a local command only. The same bytes sent to `POST /entries` MUST be refused, unless they are in the log already. | Own | Own test |
| SRV-204 | A service statement takes effect from the entry after it. The checkpoint that is the first to cover a `keys` statement is an exception: SRV-601 says who signs it. | 9943 5.1.1.1 | Replay test |
| SRV-205 | JSON MUST be refused with a repeated member, a member not named here, or a wrong type. | Own | Own test |
| SRV-206 | `policy` and `keys` statements MUST each carry `number`, from 1 upward without gaps, and `previous`, the entry of the one before, `null` for the first. | Own | Own test |
| SRV-207 | A command that writes to the log (the `apply` step of `policy`, `keys`, `remove`, `override` and `successor`) MUST take the lock of SRV-305 itself, and MUST refuse while the service runs. SRV-304 and SRV-701 to SRV-704 hold for it as for the service; only `override` passes SRV-704 without a confirmation. The witnesses are asked by the command too, so it needs a network if the policy names some. | Own: no second way into the running service; the price is a restart | Refused beside a running service; killed at random moments as in SRV-309 |
| SRV-208 | A service statement MUST be signed by a command that needs neither the log nor a network, so that the operator key can stay on another machine. It MUST show what it signs, with control characters made visible, because the JSON comes from another machine. | Own (D12) | Own test |
| SRV-209 | Every service statement other than the policy MUST have the members `name` and `origin`. They, and `iss` and `sub` of the statement, MUST be those of the policy in force. `name` and `origin` MUST be the same in every policy of a log: they are its identity for witnesses and for everybody who holds a receipt. | tlog-cosignature (the origin identifies the log); Own | A policy with another name; a statement of another log signed with the same key |

### 11.2 The policy

| Member | Type | Meaning |
|---|---|---|
| `type`, `version` | `"policy"`, 3 | Version of this format |
| `number`, `previous` | integer, text or null | SRV-206 |
| `name` | URI | `iss` of receipts |
| `origin` | text | Origin of checkpoints |
| `entry_rule` | `"sha-256-of-cose-sign1-empty-unprotected"` | How an entry is made from a statement: the SHA-256 of the tagged COSE_Sign1 with an empty unprotected header, as in section 4.1 (SRV-241) |
| `receipt_profile` | `"RFC9162_SHA256"` | The tree and the proofs of the receipts: the verifiable data structure 1 of RFC 9942, with the entry as the leaf's input |
| `operator_keys` | array | COSE keys, base64url, ML-DSA-65 or -87. Who may sign the next service statement |
| `hash_algorithms` | array of integers | Default -16, -43, -44 |
| `extra_headers` | array of integers | Always empty, any other value is refused. Labels beyond LIB-243 are not planned: a header can hold content, and an entry stays in the log for ever (D3). The member stays, because the policies of existing logs have it |
| `limits` | object | `statement`, `iss`, `sub`, `certificates`; defaults of LIB-246 and LIB-247; `statement` at most 65,536 |
| `trusted_certificates` | array of text | Certificates, roots or issuing ones, in DER and base64, each once. The rows name them, so that many issuers can share one. One that no row names is allowed and has no effect. Left out if there are none |
| `issuers` | array | Rows, below |
| `witnesses` | text | A tlog-policy file, `quorum none` if there are none; SRV-611 |
| `receipt_after_quorum` | boolean | SRV-507. Default false. With true, `witnesses` MUST have a quorum that the witnesses with a URL can satisfy |
| `removal` | boolean | Section 17. Default false; true only with `init --allow-removal` |
| `order` | `"none"` | The log promises no order but its own (9943 9.1) |
| `runs_until` | date or null | How long the operator means to run the log: a day of the calendar as `YYYY-MM-DD`, and no other form |

An issuer row:

| Member | Meaning |
|---|---|
| `iss` | Compared byte for byte. One row for each |
| `algorithms` | Numbers of section 3.5 that this issuer may sign with. Default -49 and -50. A classical number here is the operator's choice, and everybody can see it in the log |
| `keys` | COSE keys. The statement's `kid` must be the thumbprint of one. Can be empty if there are `roots` |
| `roots` | At most 16 of the `trusted_certificates`, each by its SHA-256 in lowercase hexadecimal. `x5chain` must lead to one |
| `name_in_certificate` | Default true: the first certificate must have `iss` as a URI name |
| `purposes` | Object identifiers such as `"1.3.6.1.5.5.7.3.36"`, for LIB-806. Left out: code signing or no extended key usage |
| `sub_prefixes` | `sub` must start with one of them. Default: any |

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-210 | A statement whose `iss` has no row MUST be refused: reason `issuer`. | Own (D11) | Own test |
| SRV-211 | With `x5chain`, a path MUST be checked to a root of that row by the rules of section 3.10, at the time of registration; reasons `chain`, `certificate-time`, `certificate-name`. If a certificate expires between the check and the write, the statement MUST be refused. A statement that is in the log already MUST get its receipt, also when a certificate has expired since. Classical signatures in the path are allowed only if `algorithms` has a classical number. | 9943 5.1.1.1 | `certificates.json`, judged by a policy; own test with a time between check and write, and one after the certificates |
| SRV-212 | With `kid` and no `x5chain`, only the row's keys MUST be tried. With `x5chain`, the key is that of the first certificate. A `kid` beside it that names another key of the row MUST be refused: reason `key`. Any other `kid` there names nothing that the service knows, and is not looked at. | 9943 6, 5.1.1.1 (all identifiers are checked) | Own test |
| SRV-213 | A statement with `x5t` and no `x5chain` MUST be refused, reason `chain`: the service does not look for certificates. | Own | Own test: `x5t` alone, with a good `kid` and signature |
| SRV-214 | Revocation lists MUST NOT be read. | Own (D11): an auditor could not repeat the answer | Review |
| SRV-215 | No network request MUST be made to decide on a statement. | Own (D11) | Own test: statements whose names and headers are addresses of a listener, which nobody visits. It would not see a name that is only looked up: for that, review |
| SRV-216 | A policy that would refuse its own next service statement, or lists no operator key, MUST be refused. | Own | Own test |
| SRV-217 | Every certificate in `x5chain` MUST be part of the path that was checked; reason `chain` (LIB-801). Otherwise a certificate could carry any content into the log. | Own (D3) | `foreign`, `twice` |
| SRV-218 | A policy with an issuer row for the log's own name MUST be refused, so that no issuer can speak as the service. | Own | Own test |
| SRV-219 | A version of the program that does not check certificates (0.1.0 and before) MUST refuse a policy that has `roots`, and every statement with `x5chain` or `x5t`, reason `chain`. | Own: an operator must not believe that something is checked that is not | Own test |
| SRV-223 | All `operator_keys` MUST be ML-DSA-65 or ML-DSA-87. Any one of them can sign the next policy, so the weakest would count. | Own (D19) | `operator-key-classical`, `operator-key-mixed` |
| SRV-224 | `algorithms` in a row MUST NOT be empty, hold a number twice, or hold -8 or a number outside section 3.5. A row with a key that none of its algorithms can use MUST be refused. | Own (D19) | `algorithms-*`, `key-without-algorithm` in `service.json` |
| SRV-225 | A classical issuer MUST be named as such by `policy sign`, by `policy next` and `apply`, and at every start. `init` and `policy next` MUST take a classical key or root only through an option that says so. | Own (D19) | Own test of each command |
| SRV-226 | Every entry whose statement, or a certificate of its path below the trusted one, has a classical signature MUST be marked. The signature on the trusted certificate does not count (LIB-808), whether it comes with the statement or not. `verify` MUST check the marks and give their number, and the commands of section 23 MUST find the marks themselves; the metrics MUST count new entries by both kinds. | Own (D19) | A mark that was changed; `classical-above-trusted-included` |
| SRV-227 | A log that begins with a policy of version 1 (0.1.0-alpha.2 and before) MUST be refused, with that reason. | Own: no log was meant to last yet | `version-1` |
| SRV-228 | The summary that the operator sees before signing a policy MUST show the SHA-256 of each root, the purposes, and that any certificate will do if `name_in_certificate` is false. | Own (D21) | Own test |
| SRV-229 | A policy MUST be refused if a row has no key and no root, more than 16 roots, one root twice, a root that is not in `trusted_certificates`, or one that could let nobody in: with other purposes than LIB-806 takes, with name constraints while `name_in_certificate` is true (LIB-807), or with a classical key and no classical number in `algorithms`. So it MUST be if a trusted certificate is there twice or may not issue others (LIB-804, LIB-805, LIB-807), or with or `purposes` that are empty, repeated or without a root. | Own (D21) | Own test for each |
| SRV-242 | `init` and `policy next` MUST take `--subject-prefix NAME PREFIX`, one or more, and write each into `sub_prefixes` of that issuer, beside those that are there. An empty PREFIX and an issuer that is not in the policy MUST be refused. | Own: a limit that needs an edit of the JSON is one that nobody sets | Own test, by the library and by both commands |

### 11.3 The keys statement

```json
{"type": "keys", "version": 1, "number": 1, "previous": null,
 "name": "https://log.example", "origin": "log.example/tlog/1",
 "receipt_keys": [{"alg": -49, "key": "<COSE key, base64url>", "state": "active"}],
 "checkpoint_keys": ["<key line>"]}
```

| Member | Meaning |
|---|---|
| `name`, `origin` | Those of the policy, so that `sign` can write `iss` and `sub` without the log (SRV-209) |
| `receipt_keys` | Every receipt key the log ever had, in the order of preference, which can change. The first active one signs unless a client asks for another (SRV-510) |
| `alg` | The algorithm the key signs with, section 3.5 |
| `state` | `active`, `retired` (signs no more; its receipts stay good) or `withdrawn` (stolen or in doubt) |
| `at`, `reason` | Only with `withdrawn`: since when the key is in doubt, in seconds since 1970, and a text of at most 256 characters |
| `checkpoint_keys` | Key lines of section 6.1, all with the log's origin as the name |

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-230 | The statement MUST be complete each time. One that leaves out a receipt key of the statement before, or makes a withdrawn key active again, MUST be refused. | SRV-505; Own | Own test |
| SRV-231 | At least one receipt key MUST be active. | SRV-504 | `keys-none-active` |
| SRV-232 | The service MUST have the private key of every active receipt key and of every checkpoint key, and MUST NOT start without one of them. `keys apply` MUST check that before it writes, for the keys that the new statement names and not for those of the statement before: a lost key can then be replaced. `policy apply` and `override apply` need the private keys of the checkpoint keys in force. | Own | Refused start; refused `apply`; a lost key replaced |
| SRV-233 | The first active receipt key MUST be ML-DSA-65 or ML-DSA-87, so that a plain request gets a post-quantum receipt. Classical receipt keys MAY follow it, for clients that do not know ML-DSA (SRV-510). | Own (D19) | `keys-first-classical`, `keys-classical-second` |
| SRV-234 | `checkpoint_keys` MUST hold a key line of type `h'06'`, and MAY hold at most one of type `h'01'` beside it. The line of type `h'06'` MUST be the first. | Own (D19); tlog-checkpoint | `checkpoint-key-classical-only` |
| SRV-235 | `init` without options MUST make ML-DSA-65 keys for receipts and for the operator, and an ML-DSA-44 key for checkpoints. ML-DSA-87 MAY be chosen for the first two. | Own (D19) | Own test |
| SRV-236 | From one `keys` statement to the next a receipt key MUST only go from `active` to `retired` or `withdrawn`, and from `retired` to `withdrawn`. Its `alg` MUST NOT change. `at` and `reason` of a withdrawn key stay as they are. | Own | `transitions` in `service.json` |
| SRV-237 | The checkpoint key of type `h'06'` MUST be the same in every `keys` statement of a log: witnesses and clients know the log by it. A line of type `h'01'` MAY be added or dropped, and replacing one is both in one statement. Whoever knows the log by that key alone, such as a witness, then sees another log: `keys next` and `keys apply` MUST say so and name the key, and `keys sign`, which does not know the log, MUST say that it can be so. If the key of type `h'06'` is stolen, the log ends and a successor begins (SRV-707). | tlog-cosignature; the witness network's rule that a known log is not reconfigured | `transitions` in `service.json` |
| SRV-238 | `init` MUST be able to take several operator keys. With only one it MUST say that nobody can change the policy or the keys any more if that key is lost. The public keys of the operators in force MUST be in a file of the log, which every start and every change bring up to date, and a command MUST print them: whoever checks a `keys` statement needs them (CLI-108 to CLI-110). | Own (D12) | Own test |
| SRV-239 | `init --classical-receipt-key` MUST add an ES256 receipt key after the ML-DSA one, and `keys next` MUST be able to add one later. Both MUST say what it is for: clients that know no ML-DSA. | Own (D18, D19) | Both receipts of one entry |
| SRV-240 | A `policy` or `keys` statement MAY have up to 4,194,304 bytes: one ML-DSA key takes about 2.6 KB in a policy. For every other statement the limit of section 8 stays, also at `POST /entries`. Whoever reads the log needs the larger limit for these two (LIB-701). | Own (D19) | A policy over 65,536 bytes through signing, applying, `verify` and its receipt |
| SRV-241 | From version 3 on, a policy MUST have `entry_rule` and `receipt_profile`, so that somebody who checks receipts of several operators finds the rules in a signed text of each log. Another value MUST be refused. A policy of version 2 (0.1.0-alpha.3) MUST NOT have them; the same rules hold for its log. `policy next` writes version 3; a policy of version 2 MAY follow one of version 2; none MAY have an older version than the one before it. | Own (D2) | `entry-rule-*`, `receipt-profile-*`, `version-*` in `service.json`; a log of 0.1.0-alpha.3 |

### 11.4 Changing the policy or the keys

| Command | Where | Does |
|---|---|---|
| `policy next`, `keys next` | On the server | Prints the statement in force as JSON, with `number` and `previous` of the next one, to be edited |
| `policy sign --key FILE`, `keys sign --key FILE` | On the operator's machine | Checks the JSON, shows it, writes the signed statement |
| `policy apply`, `keys apply` | On the server, with the service stopped | Checks the statement against the log and writes it (SRV-207). The one that is in force already is a success; an older one that is in the log is an error, because applying it changes nothing |

The service finds a private key by its public key, in the regular files of the
log's directory whose names begin with `receipt-key` or `checkpoint-key` and end
with `.pem`. Each of these files MUST be private (SRV-508), whichever key it
has. One that cannot be read matters only if a key is missing, and is then named.

A receipt key is replaced like this:

1. `keys make --algorithm ml-dsa-65 --out FILE`, on the server: makes a private
   key and a file with the public one. `FILE` has such a name, for example
   `receipt-key-2.pem` in the log's directory. There is never a private key
   without its public one.
2. `keys next --add FILE.pub --retire KID`: prints the next statement. The new
   key comes first.
3. `keys sign` with the operator key, elsewhere.
4. Stop the service, `keys apply`, start it.
5. Delete the old private key. The programs do not do that.

The operator key can be behind another program:

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-291 | `policy sign`, `keys sign` and `override sign` MUST have the options of section 20.2, with the same rules. The documentation MUST say how such a key becomes the only operator key: `init` always makes one in a file, so that file has to go out of `operator_keys` in the next policy. | Own (D20) | A log whose only operator key is behind a program |
| SRV-292 | The private keys for receipts, checkpoints and cosignatures stay in files, and the service MUST NOT start a program to sign. It signs at every commit and for every receipt that somebody asks for, so a slow or absent program would stop the log, and whoever takes over the service could use the device as well. | Own (D20) | Review |

`remove`, `override` and `successor` have the steps `next`, `sign` and `apply` as
well. The statement
`override` is:

```json
{"type": "override", "version": 1,
 "name": "https://log.example", "origin": "log.example/tlog/1",
 "size": 1000, "root": "<64 hexadecimal digits>"}
```

### 11.5 Repeating the decisions

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-220 | `scitt-server verify`, given only what is public (sections 13.3 and 13.4), MUST repeat every decision: each entry against the policy in force before it, the tree against each checkpoint given, service statements in order. It MUST name the first entry that fails. | 9943 5.1.1.2, 5.1.3 | One changed byte in each kind of data |
| SRV-221 | The time of registration MUST be stored and published for each entry, because certificates are checked against it. It MUST NOT be before that of the newest entry: if the clock is behind, the time of the newest entry is taken. | 9943 5.1.1.2, 7 | SRV-220 with an expired certificate |
| SRV-222 | `verify --checkpoint FILE` MUST tell whether the log continues a checkpoint that somebody kept. The signature of the file by a checkpoint key of this log MUST be checked first; without it the answer is about the file and never `fork`. That key is the one of type `h'06'`, which never changes (SRV-237). A file with a signature of type `h'01'` alone counts as not signed: whoever can forge or steal a classical key could otherwise make a fork that the log never signed (SRV-607). Then: if the log has at least that size, and its root at that size is another one, the answer is `fork`; if the log is smaller, `entries lost`; else the log continues it. The three answers MUST have different exit codes. | LIB-531; Own | A checkpoint of the same log, of a log restored to a smaller size, of a fork, and one with a wrong signature |

## 12. The log

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-301 | In this version all state of a log is in one SQLite file, except private keys and the anchor file. That is not a promise: another version MAY store it in another way, under SRV-906. Write-ahead log, `synchronous = FULL`, `secure_delete` on. | Own (D4) | Own test reads the settings |
| SRV-302 | One batch MUST be one transaction: bodies, times, index of entries, tiles, tree state, checkpoint. A batch is what arrived while the batch before was written, at most 4,096 entries and 32 MiB; the service never waits on purpose. | Own (D4) | Own test: more than 4,096 or 32 MiB that wait give two checkpoints; a write that fails leaves nothing. That it does not wait: review |
| SRV-303 | Indexes MUST be consecutive from 0. | 9162 2.1 | SRV-220 |
| SRV-304 | A receipt, a checkpoint or a 2xx answer MUST NOT leave the process before the transaction is committed and the anchor file is synced. | 9943 6.3; anchor: Own | SRV-309 |
| SRV-305 | Two processes MUST NOT write to one log. The second MUST refuse to start. | Own | Own test |
| SRV-306 | If a commit or a sync fails, the process MUST stop writing and exit. It MUST NOT try the same sync again. | Own: after a failed sync the state of the file is not known | Own test with a failing file system |
| SRV-307 | If free disk space is under a limit (`--min-free-disk`, default 256 MiB), the log MUST become read-only: `GET` works, `POST` gets 503 with the word `read-only`. The disk of the anchor file needs 1 MiB. A line that is missing after a crash and cannot be added at the start has the same effect. The operator MUST hear on standard error which disk it is when this begins, and when it ends, in at most one line a minute. | Own | Own test for each disk. That the limit of the second is 1 MiB and not another small number: review, because a test would need a file system of that size |
| SRV-314 | If the clock is more than 31 days ahead of the last good time, no entry MUST be made, by the service or by a command that changes the log: `POST` gets 503 with the word `read-only`. A statement that is in the log MUST get its receipt all the same, and reads go on. The last good time is the later of two: that of the newest entry, and what the clock said last while this rule let entries in. The service MUST write that down each hour, in the file `clock` in the directory of the log. A clock from before the release of the program is never written. `serve --confirm-clock` makes the time of the clock a good one, unless it is from before the release of the program, which is an error; if that was not needed, the service MUST say so. If the record of SRV-312 is from a version that wrote no such file, or the log has the format of 0.1.0, one time of the clock up to ten years after the release of the program is a good one, and the operator MUST hear which. A time in the file that is more than 31 days after the clock of the start counts as none. When the clock is right again, the log MUST go on without a restart. The operator MUST hear of the beginning and the end. The file is no part of the log, of a backup or of a copy, and SRV-312 does not hold for it: it only says whether the clock can be right, and without it the newest entry counts. | Own: the time never goes back (SRV-221), so one wrong entry would give all later ones its time | Own test: 31 days and one second more; a jump while it runs, and back; a quiet log; the file missing or damaged; a clock in 2000; an entry of 2099 |
| SRV-315 | If the newest entry is ahead of the clock, the service MUST say so at the start and once a day, from 5 minutes on, and in the metrics (SRV-904). From more than an hour on, no entry MUST be made, as in SRV-314, and the text MUST say that the clock or the log is wrong, unless the operator gives `--allow-wrong-times` to `serve` or to the command that changes the log. The text MUST say then that new entries get a wrong time, and the rule of SRV-314 MUST NOT take the time of the newest entry for a good one: if none is written down, it takes the first time of the clock up to ten years after the release of the program, and the service MUST say which that is. `verify` MUST name the first such entry and their number, and end well: nothing is damaged. | Own: a false time is seen by nobody else (SRV-727) | Own test: an hour, and one second more; with the option and without it; a log in a directory and a public one |
| SRV-316 | `init` MUST refuse a clock from before the release of the program, and one more than ten years after it if `--confirm-clock` is not given. It MUST print the time of the first entry, and that no time can be changed later. | Own: a new log has no time to compare with | Own test of both limits |
| SRV-317 | The service MUST write to standard error that statements in the name of an issuer of the policy were refused, with the number and the reason: at most one line a minute for each issuer and reason, and 30 for all. It MUST NOT write an issuer that the policy does not have, nor anything else of the statement: anybody can send one. | Own: the operator sees which partner cannot register | Own test: a known issuer and an unknown one; more than 30 issuers |
| SRV-308 | At every start the tree state MUST be computed from the stored tiles and compared with the newest checkpoint; a difference stops the start. The start MUST compare the bodies of the newest 65,536 entries with their identifiers and these with the tiles, and MUST say how many older entries are left. Those, with the other tiles and the older lines of the anchor file, MUST be compared while the service runs, and so MUST the list of service statements (section 11.1). How far this is MUST be stored after each 65,536 entries at most. The next start MUST go on there, and compare the next such part before the first answer. Damage that is found MUST stop the service, also for writing, and MUST be noted in the file `damage.txt`; while that exists, a start compares everything first, and removes it if all is right. An error of the disk is no damage. The service MUST warn if the check has no end after a week or three starts. The option `--check-all` compares everything first at any start. | Own (D4) | Own tests: one changed row for each table; a check that goes on after a restart; damage without `damage.txt` |
| SRV-312 | Nothing that a start does not compare may decide what the service does, unless a signature or this record says that it is right. With each checkpoint, in the same transaction, the service MUST store a record with: its version; the name of the log; size and root; the time of the newest entry; address and anchor path; the numbers and hashes of all service statements; the tables `restored`, `cosigned` and `quorum`; the newest checkpoint that the service saw with a quorum of the policy then in force (SRV-507); the number of classical signatures; how far the check of SRV-308 is; and that the service writes down good times of its clock (SRV-314). It has a tag, HMAC-SHA256. The key is made with HKDF-SHA256 from the seed of the ML-DSA key for checkpoints, without a salt; the info is `scitt-server: state of a log`, a zero byte and the name of the log. Tags MUST be compared in constant time. If the record is missing, wrong, of another version or not of the newest checkpoint, or if the statements differ, the start MUST compare every entry before the first answer. If another field differs, the start MUST stop, but for the tables of witnesses, whose rows are compared with signatures. | Own | Own tests: the vectors of RFC 4231 and RFC 5869; a row removed, changed and added; no record, an older one and one with another tag; an older database with its own record |
| SRV-313 | A file or a directory that the user of the program may not use MUST NOT be called missing. The message MUST name it, its owner and its mode, and the user of the program. This holds for logs, copies, witnesses, private keys and certificates. | Own: whoever reads "there is no log" changes a path that is right | Own test: each kind with the mode 0, and a log that is missing |
| SRV-311 | No receipt MUST be signed unless its proof leads from the body, hashed again, to the root of the published checkpoint. Statements that are given out in groups of 256 MUST give their tile. A read MUST NOT show an entry, a tile or a checkpoint that is not published yet (SRV-304). | Own | Own test: a changed tile that no start has read; a database ahead of the published state |
| SRV-309 | A process killed at any moment MUST lose no entry that was answered with 2xx, and MUST start again without help. | Own | Kills at random moments under load, 300 by default; every receipt kept by the client is checked afterwards |
| SRV-310 | Two different checkpoints of the same size MUST never be signed. | tlog-checkpoint | SRV-309, and section 16 |

A read-only log answers every `GET`; it writes nothing and signs no new
checkpoint.

**Anchor file.** One line for each published checkpoint: size, space, root in
base64, space, seconds since 1970, LF. A last line without LF was cut by a
crash: it is ignored, and removed before the next line is written.

## 13. HTTP

### 13.1 SCRAPI

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-401 | The four resources of SCRAPI MUST be served: `/.well-known/scitt-keys`, `/.well-known/scitt-keys/{kid}`, `POST /entries`, `GET /entries/{id}`. | SCRAPI 2.1 to 2.4 | Conformance program (section 22): `keys-status`, `key-base64url`, `register-status`, `resolve-status` |
| SRV-402 | `{id}` is the entry, 64 lowercase hexadecimal digits. Any other form is 400 "Invalid locator". | SCRAPI 2.4.3 (a 4xx); form and title: Own (D2) | Conformance program (section 22): `entry-unknown`, `register-location` |
| SRV-403 | `POST` MUST answer 201 with the receipt, `Location` and `Content-Type: application/cose`; 202 only as in SRV-507. | SCRAPI 2.3.1, 2.3.2 | Conformance program (section 22): `register-*` |
| SRV-404 | `Location` MUST be the absolute URL of `/entries/{id}`, made from the configured public URL, not from the request. | SCRAPI 2.3.1; Own | Own test with a false `Host` |
| SRV-405 | `GET /entries/{id}` MUST answer 200 with a fresh receipt; 204 with `Retry-After` and `Cache-Control: no-store` while SRV-507 holds it back; 404 otherwise. | SCRAPI 2.4 | Conformance program (section 22): `resolve-*`, `entry-unknown` |
| SRV-406 | A key MUST be found by its `kid` in base64url without padding. Our `kid` values are 32 bytes and have no other form in a URL. | SCRAPI 2.2 | Conformance program (section 22): `key-base64url`, `key-unknown` |
| SRV-407 | Every 4xx and 5xx MUST have a body of RFC 9290 with title and detail, as in the table below. | SCRAPI 2 | Every refusal |
| SRV-433 | [contract/openapi.json](../contract/openapi.json) MUST have every address of the service with its methods, and for each answer the status, the media type, the headers `Location`, `Retry-After`, `Cache-Control` and `Allow`, and the words that the detail of an error begins with. A change that takes one of them away is a breaking one. | Own | Each address is asked of a running service; every answer that the other tests get is looked up in the file; a new address does not build without its line |
| SRV-408 | Requests MUST be limited by address, and new entries by issuer, as section 13.1.1 says, unless the operator chose `none`. Over the limit the answer is 429 with `Retry-After`: the whole seconds, rounded up, after which one more is taken. A statement counts for its issuer from the time on when it is let in, once for all requests that bring it, and not if it is in the log already. | SCRAPI 4.3, 5.3 | Own test; conformance program |
| SRV-409 | A header of a request MUST NOT decide for which address it counts, unless the request comes from a proxy that the operator named (`--trusted-proxy`). | Own | A false `X-Forwarded-For`, with and without a proxy |

| Cause | Status | Title | First word of `detail` |
|---|---|---|---|
| Too long | 413 | Statement Too Large | `length` |
| Media type | 415 | Unsupported Media Type | `media-type` |
| `encoding`, `header`, `critical`, `claims` | 400 | Malformed request | The category |
| Algorithm not in the issuer's row | 400 | Bad Signature Algorithm | `algorithm` |
| No payload | 400 | Payload Missing | `payload-missing` |
| Profile | 400 | Rejected | The reason word of section 3.4 |
| Policy row | 400 | Rejected | `issuer`, `subject`, `key`, `chain`, `certificate-name`, `certificate-time` |
| Signature | 400 | Rejected | `signature` |
| Unknown entry | 404 | Not Found | `entry` |
| No such checkpoint, tile or bundle of statements | 404 | Not Found | `checkpoint`, `tile`, `statements` |
| Entry in the path is not 64 hexadecimal digits (SRV-402) | 400 | Invalid locator | `locator` |
| `alg` in the query is no number, or twice | 400 | Malformed request | `query` |
| No active key for `alg` | 404 | Not Found | `algorithm` |
| Unknown key | 404 | No such key | `key` |
| Unknown path | 404 | Not Found | `path` |
| Wrong method | 405, with `Allow` | Method Not Allowed | `method` |
| Body not received in time | 408 | Request Timeout | `time` |
| Writing failed (SRV-306) | 500 | Internal Server Error | `storage` |
| Rate | 429 | Too Many Requests | `rate` |
| Queue full, read-only | 503 | Service Unavailable | `queue`, `read-only` |

A failed write is 500 and not 503: a client takes 503 as "not registered", and
after a failed write nobody knows.

After the first word comes `: ` and a sentence. The first words are part of
the interface and do not change.

#### 13.1.1 Limits for each client

Source of all: Own. SCRAPI 5.3 leaves the limits to the service.

| What | Option | Default | Why this default |
|---|---|---|---|
| Requests a minute from one address | `--requests-per-minute` | 12,000, which is 200 a second | A registration and a receipt take the most time of the processor, about 0.5 ms each. An address that uses all of this keeps a tenth of one core busy |
| New entries a minute of one issuer | `--entries-per-minute` | 6,000, which is 100 a second | Entries stay for ever, and one takes 4 to 5 KB. An issuer that uses all of this adds about 40 GB a day |
| Connections of one address at a time | `--connections-per-address` | A quarter of all | One address cannot hold them all, and one with many programs behind it still has many |

The numbers were measured with ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
on a 14-core arm64 at 2.6 GHz.

- **Every limit of the table is the operator's choice:** a number up to 4,294,967,295, or
  `none`. 0 is refused. The start MUST print the limits that hold, and the metrics MUST show
  them; `none` is no reason for a warning. `--requests-per-minute NETWORK=NUMBER` is for
  each address of a network, where the smallest network counts, and
  `--entries-per-minute ISSUER=NUMBER` is for one issuer. Two limits for the same one stop
  the start, also if a network is written in two ways. A limit without effect gives a
  warning: for an issuer that the policy does not have, or for this machine.
- **A number a minute.** Who used nothing for a minute can use the whole number at once;
  after that it comes back evenly. So at most twice the number is taken in any minute. A
  refused request is not counted, so asking too early does not make the wait longer.
- **By address.** Every request at the public address counts, whatever it asks for
  and whatever the answer is. An IPv6 address counts together with all of its /64,
  because one machine can have all of them. An IPv4 address in IPv6 form is the IPv4
  address. A /48 or a /56 is many clients, also for connections, because some providers give
  each household its own part of one. So one who has a whole /56 can hold all connections.
  IPv4 clients that come through NAT64 (`64:ff9b::/96`) are in one /64 and count as one.
- **By issuer.** Only a statement that becomes a new entry counts, once its signature
  is checked and it is on the disk. The names and the statements of issuers are
  public: a forged statement, or one that is in the log already, MUST NOT take
  anything from the issuer. One that is in the log gets its receipt also when the
  issuer is over its limit. Statements that are under way at the same time can go
  over the limit, by fewer than the queue has places; the issuer then waits longer.
- **Connections.** One over the limit is closed at once, without an answer: nothing is read
  and no key is exchanged. It counts from its start, before TLS.
- **Long answers.** The answers over 64 KiB that are not sent yet can have 512 MiB in all,
  and those for one address MUST NOT have more than a quarter of that, so that one address
  cannot keep others from reading the log. An answer counts from the time on when it is
  ready until it is sent or its connection ends. One more is 503 with the word `queue`. One
  that is longer than the share alone is given if the address has no other. This has no
  option. The commands of section 23 ask for 8 bundles of statements at once, which are
  96 MiB with statements of 48 KiB, the limit of the first policy, and so have room.
- **A proxy in front.** The operator names it by its address, or a pool of them by the
  network. A request from it counts for the last address in `X-Forwarded-For` that is not
  one of such a proxy. The proxy has to add the address of its client itself. If there is
  no address, or one that cannot be read, such as one with a zone, the request counts for
  the last proxy. Its connections are not limited by address. The documentation MUST say
  that no client may be in a network that is named so: it could give any other address as
  its own.
- **This machine.** A loopback address MUST NOT be limited by address if it is not named as
  a proxy: behind a proxy on the same machine that nobody named, one client could use up
  what is there for all. The limit by issuer holds. Without a named proxy the start MUST
  say so if there is a limit by address, also with TLS, because a proxy can speak TLS too.
- **Memory.** What addresses asked for is in a table of 65,536 places (2 MiB) that never
  grows. When there is no free place for a new address, it gets that of the one that used
  the least among 8, and that one starts again with its whole number. So too many addresses
  weaken the limit and shut nobody out. The metrics count this. For connections and for long
  answers there is one number for each address that has one, and for issuers never more than
  the policy has. A restart forgets all.
- **What the client reads.** The body is that of SRV-407 with the word `rate`. The
  sentence gives the limit and says whether it is that of an address or of an issuer.
- **What this does not stop:** a client with many addresses or a large IPv6 network, and a flood that fills the
  network.
- **A witness** (section 21) has the limit of connections and the named proxies too, with
  the same options and default, because one address could else keep all logs from it. Logs
  at one address, or behind a proxy that nobody named, share the limit. It has no limit of
  requests: WIT-109 says when it answers 429.

### 13.2 Serving

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-410 | TLS 1.3 only. Without a certificate the start MUST be refused, on a loopback address too, and the message MUST name the ways to go on that this address has. The library MUST refuse it in the same way. Plain HTTP on a loopback address MUST need the option `--plain-http`, which MUST be refused for any other address; plain HTTP on any address MUST need `--insecure-plain-http-on-network`, for example behind a proxy in a container. Each MUST be logged as a warning at every start. A Unix socket is not planned: a proxy on the same machine reaches the loopback address as well. The address of the metrics is the one exception: it is plain HTTP and MUST be a loopback address. It has nothing secret (SRV-903), and a program that takes its port gets no statement and no key. | SCRAPI 4.4.1.2; Own (D19, D22) | Refused starts; the warnings |
| SRV-414 | The key exchange MUST contain ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)): X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024 of [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), in this order, as far as the TLS library has them. A client that offers none MUST be refused, and the log line MUST say that this is the reason. It MUST name the option of SRV-415 if that can let the client in, and MUST NOT name it otherwise. | Own (D19) | A client for each group; one with secp256r1 only; one with TLS 1.2 only |
| SRV-415 | The option `--allow-classical-tls` adds secp256r1, secp384r1 and TLS 1.2. It MUST be logged as a warning at every start and MUST show in the metrics. The metrics MUST count connections as post-quantum, classical, and refused for want of ML-KEM. | Own (D19): a weaker choice is named and visible | Own test of each count |
| SRV-416 | On plain HTTP the start MUST say that the service cannot see whether the proxy in front of it uses ML-KEM, and the documentation MUST say that this is then the operator's task. The service MUST NOT take a header of the proxy as proof. | Own (D19) | Own test; the documentation: review |
| SRV-417 | The documentation MUST list what stays classical and why. It MUST say that, as far as the project knows, no public authority issues certificates with ML-DSA; that ML-DSA in TLS has no RFC yet, only [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/); and that a client which trusts a classical authority too can be led to another server by somebody who can break its signatures. | Own (D19, D24) | Review |
| SRV-411 | Time to read a request, number of connections, length of the queue and memory for answers that are not sent yet MUST be limited. The operator can set the number of connections (`--max-connections`) and the length of the queue (`--max-waiting`), 4,096 each by default. Registrations MUST have three quarters of the queue at most, so that they never keep others from reading. The connections of each address MUST be limited too, as section 13.1.1 says, unless the operator chose `none`, and so MUST the memory for its long answers. A connection on which no request comes for 10 seconds MUST be closed, also after an answer. | SCRAPI 4.4.1.1; Own | Own tests: a slow sender; a client that does not read, while another waits for its place; one request more than the queue has room for; a long answer more than the memory has room for; an idle connection; one address with too many; one address that has all the long answers it can, while another copies the log; each way in which a long answer ends |
| SRV-418 | `cert create` MUST make a certificate for the names and IP addresses that it gets, for a first try or a private network, for 90 days if nothing else is asked and never for more than 397. An authority made for it alone MUST sign it, and the private key of that authority MUST NOT be written anywhere: clients trust the authority, and whoever steals the key of the service must not be able to make another certificate for them. Each private key of the service MUST be readable by its owner alone, and no file MUST be written over. A directory in which others can write MUST be refused. The authorities of the two certificates have the same name. The program MUST say how to renew. It makes two such certificates, one with ML-DSA-65 and one with ECDSA and P-256, unless `--algorithm` asks for one of them. The program MUST say which of them are post-quantum (FIPS 204) and which classical. The certificates MUST be readable by everybody that the umask lets in, because clients can be other users. | Own (D22) | Own tests: right and wrong names, before and after its time, another authority; client and witness with `--ca`, also against a certificate that the key of the service signed; `openssl verify` with its strict checks |
| SRV-419 | From 14 days before the certificate ends, the service MUST say so at each start, at each time it reads the file, and once a day while it runs, for each certificate by the name of its file, and MUST say clearly if it has ended. It starts all the same: the clients refuse it. | Own (D22) | Own test with a certificate for 13 days, one that has ended, and one for 90 days |
| SRV-425 | `--tls-cert` and `--tls-key` MAY be there twice: one certificate with a key for ML-DSA-44, ML-DSA-65 or ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)) and one with a classical key, in any order. The numbers of the signatures are those of [draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/). A client that offers the ML-DSA of the first MUST get that one, whatever else it offers, and any other the classical one. If the two certificates are signed by different authorities, each start and each reload MUST warn that a client which offers ML-DSA has to trust that of the first, and MUST name both; the documentation MUST give the order of steps for a running service. One pair of files MAY have both certificates, each followed by those that vouch for it, and both keys; a file with several keys of which none is for the first certificate MUST be refused, and the message MUST name the second `--tls-cert`. A certificate that has no key and vouches for no other one there, and a key without a certificate, stop no start: earlier versions ignored them. Each start and each reload MUST warn that they are not used. Two of one kind, or a key of another certificate, MUST stop the start. | Own (D24) | Clients that offer both, one of the two, and TLS 1.2; both orders; wrong files; both in one pair of files, with and without longer chains |
| SRV-426 | With one certificate a client that cannot check it MUST be refused, and the log line MUST say that this is the reason and of which kind the certificate is. A client of TLS 1.2 cannot use a key for ML-DSA. There is no other certificate in its place. | Own (D24) | Own test of each kind |
| SRV-427 | Each start and each reload MUST say of each certificate which file it is and whether it is post-quantum or classical. Post-quantum MUST be said only if every signature in the file is one with ML-DSA; else only the key is. The metrics MUST have, for each certificate by its kind, when it ends and how often it was chosen, and MUST count the clients refused by SRV-426 and those that ended the handshake because they do not trust the authority. | Own (D24) | Own test |
| SRV-428 | At a SIGHUP both certificates MUST be read again. If one of the files is wrong, both old ones MUST stay. | Own (D24) | Own test |
| SRV-429 | Where this program is the client, an option MUST demand that every signature of the certificates and of the handshake is one with ML-DSA: `--require-post-quantum-certificate-of-log` (copies), `-of-logs` (witness) and `-of-witnesses` (log). With it nothing else MUST be offered, `http` MUST be refused, and nothing MUST be sent to a server that has no such certificate. It is off by default. Without it ML-DSA MUST be offered first. | Own (D24) | A log with both certificates, with each alone, and with `http`; a classical authority above a key for ML-DSA |
| SRV-412 | Browsers MAY read from any origin; `POST` from another origin MUST NOT be enabled. | Own | Own test: no `Access-Control-` header in the answer to a preflight or a `POST` |
| SRV-413 | No request, whatever its path, query, headers or body, MUST lead to an error of the log: SRV-306 stops the service, so such a request would stop it for everybody. A size, index or tile number over 2^63-1 is 404. | Own | Each number in a path at 2^63-1, 2^63 and 2^64; fuzzing of paths |

### 13.3 The log for everybody

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-420 | `/tlog/{n}/checkpoint`, `/tlog/{n}/tile/...` MUST be served as tlog-tiles says; `{n}` is the number of the log, 1 for the first. The origin is the public URL without scheme, then `/tlog/{n}`. | [tlog-tiles][tiles] | An outside tile reader |
| SRV-421 | A partial tile MUST be served for every published size, and MAY be given up when the full tile exists. | tlog-tiles | Own test |
| SRV-422 | Hash tiles MUST never be deleted. | Own (D7) | Review |
| SRV-423 | Published checkpoints MUST be kept with their cosignatures and served at `/tlog/{n}/checkpoint/{size}`; 404 for a size never published. Those without cosignature MAY be deleted after 30 days if a newer one covers them, which must be a cosigned one if the policy has witnesses. A fresh receipt is always to be had, and the root of every size can be computed. What is lost is the operator's signature under the root of that size. The documentation MUST say this, and that each commit takes about 3.4 KB for its checkpoint. This version deletes none. | Own | Own test |
| SRV-424 | `/tlog/{n}/policy` and `/tlog/{n}/keys` MUST answer with the service statement in force, as COSE. `/policy` and `/keys` MUST answer the same for the log that takes new entries, so that a client need not know its number. The entry of such a statement is in the log like any other: a receipt proves that it is one. | Own; 9943 5.1.1.1 (available to all relying parties) | Own test before and after a change |

### 13.4 Bodies and proofs

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-430 | `/entries/{id}/statement` MUST answer with the registered form. | 9943 5.1.1.2; path as in scitt-ccf-ledger | Own test |
| SRV-431 | `/entries/{id}/tlog-proof` MUST answer with a file of LIB-532 for the checkpoint that `/tlog/{n}/checkpoint` shows (SRV-608), without `extra`, and with the content type `text/plain`. If there is no such entry, it MUST be 404. If that checkpoint does not cover the entry yet, it MUST be 204 with `Retry-After` and `Cache-Control: no-store`, as in SRV-405: a program has to tell "wait" from "no". If the checkpoint is missing in the database or cannot be read, it MUST be 500 with the word `damaged`, for that request only; the log says so, once a minute at most, and `scitt_refusals_total` counts it. An entry of the service itself has a proof, too. | [tlog-proof][tp] | Own test: before and after the quorum; the file verifies |
| SRV-432 | `/tlog/{n}/statements/{k}` MUST answer with a CBOR array for entries 256k to 256k+255 or to the published size: for each `[time, body]`, with `null` for a removed body. | Own | SRV-220 |

## 14. Receipts and keys

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-501 | A receipt MUST have the form of section 5.1: `iss` the policy's `name`, `sub` the statement's, `iat` the time of registration, also when issued again later. | 9943 6, 7 | Conformance program (section 22): `receipt-*` |
| SRV-502 | Its size MUST be that of a published checkpoint: the newest with a satisfied quorum that covers the entry; if there is none, the newest that covers it. Under SRV-507 it is the newest state for which that rule gives receipts. | Own (D13) | LIB-431 succeeds for every receipt |
| SRV-503 | The receipt key, the checkpoint key and each operator key MUST be different keys. | 9943 9.4 | Refused start |
| SRV-504 | From the `keys` statement on, every receipt MUST be signed as that statement says, also one for an older entry. Nothing else about the entry changes: index, time and `sub` stay. | 9943 9.4; SCRAPI 2.1 (a fresh receipt under a current key) | One entry before and after a rotation |
| SRV-505 | All receipt keys ever listed MUST be served for ever, also withdrawn ones. | SCRAPI 2.1 | Own test after a rotation |
| SRV-506 | A `keys` statement can mark a key as withdrawn. From then on no receipt MUST be signed with it, and the service MUST say at every start which keys are withdrawn and why. | 9943 9.4.2 | Own test |
| SRV-507 | If the policy in force says `receipt_after_quorum`, a receipt MUST be given only for an entry that one of these covers: a checkpoint whose cosignatures satisfy the quorum of that policy; one that satisfied, with the entries it has, the quorum of an earlier policy that let receipts wait too; the last checkpoint from before the policy that began to let them wait. So neither other witnesses nor the rule itself take back a receipt that could be had, and only later entries wait for the new ones. A later policy without the rule ends this: the next one with it begins anew. Which policies these are MUST come from the log, and the signatures MUST be checked at every start. A quorum of an earlier policy MUST count only if the record of SRV-312 says that the service itself saw it: whoever has the keys of former witnesses can sign with any date. Without such a record, and for a stored checkpoint that cannot be used, the entries wait for the next quorum, with a warning at the start. What the tables say only tells where to look for signatures of the witnesses of now. Until then `POST` MUST answer 202 with `Location`, when the entry is on the disk, and `GET` 204 (SRV-405), both with `Retry-After`. The same statement again is the same entry and gets the same `Location`. | SCRAPI 2.3.2, 2.4; Own (D13) | Own tests: no quorum, a kill, the same statement again, a lost witness, the rule turned on, off and on again, other witnesses that do not answer, signatures of a former witness that came later, no record, a damaged checkpoint; conformance program with a slow witness |
| SRV-514 | Who waits MUST take no thread, no connection and no place in the queue, and nothing of it is stored: an entry waits if it is not covered. So a restart changes nothing, any number can wait, and one checkpoint serves all. Registration goes on while the quorum is missing. | Own: thousands of entries a second, and a slow witness | 200 entries with room for 8 requests |
| SRV-515 | `Retry-After` under SRV-507 MUST be the time since the checkpoint that covers the entry was sent, or 1 second if it can be sent at once: with a slow witness a client asks less often each time. If the next checkpoint has to wait, it MUST be the whole interval of SRV-602, not the rest of it: clients then come back one after the other, as they came. If no checkpoint has got a quorum for longer than this interval and the time for an answer, it MUST be at least that time. It is never less than 1 and never more than 60 seconds. | Own | Own test |
| SRV-516 | Under SRV-507 every start, `policy sign`, the start page and the warning of SRV-609 MUST say that receipts wait, and a log that is read-only MUST say that those are not given. The metrics MUST show how many entries wait, and since when the oldest does, by the time of its entry, so that a restart does not begin anew. If the log cannot be read for that, the metrics MUST count an error. | Own | Own test |
| SRV-517 | The library MUST have a call that sends the newest checkpoint to the witnesses once, for a program that registers without `serve`. | Own | Own test; the example in the documentation is compiled |
| SRV-508 | Private keys MUST be read from files that only the service's user can read, or from a file descriptor. A file others can read MUST stop the start. | Own | Own test |
| SRV-510 | With more than one active receipt key, `GET /entries/{id}?alg=N` MUST answer with a receipt under the first active key whose `alg` is N, the COSE number in decimal. Without `alg` it MUST be the first active key, as SCRAPI expects. | Own (D18) | Both receipts of one entry; the plain answer has the same `alg` before and after |
| SRV-511 | Both receipts MUST be for the same tree size when nothing was published between the two requests. | SRV-502; Own (D18) | One checkpoint proves the size of both |
| SRV-512 | An `alg` that is no integer, or is given twice, MUST be 400. One without an active key MUST be 404. An unknown entry is 404 in every case. | Own (D18) | Own test |
| SRV-513 | `POST /entries` MUST NOT read `alg`. `Location` MUST NOT contain it. | Own (D18) | Own test |

## 15. Checkpoints and witnesses

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-601 | Each committed batch MUST give one checkpoint, signed with ML-DSA-44, type `h'06'`, and also with Ed25519, type `h'01'`, if the log has such a key, and by no other key of the log. The checkpoint that is the first to cover a `keys` statement MUST be signed with the keys that this statement names. A key of type `h'01'` that it drops MUST sign this one checkpoint too if its private key is still there, so that whoever knows the log by it sees the change; if not, `keys apply` MUST say that they see no checkpoint of the change. `verify` MUST refuse a stored checkpoint with any other signature in the name of the log. The time in the signature of type `h'06'` MUST NOT go back while the size grows: if the clock is behind, SRV-221 gives it. | [tlog-checkpoint][cp], [tlog-cosignature][cosig]; Own (D19) | Own test |
| SRV-607 | The Ed25519 checkpoint key MUST be made only on request (`init --classical-checkpoint-key`). The reason for it: on 22 December 2026 the [witness network](https://witness-network.org/participate) asked logs for type `h'01'`. The documentation MUST say so, and that who wants post-quantum checkpoints trusts the ML-DSA key alone (LIB-507). | Own (D19) | Own test; the documentation: review |
| SRV-602 | The newest checkpoint MUST be sent to each witness that the policy names with a URL, at most once in 10 seconds by default, with a proof from the size the witness last confirmed, and with the signatures of the log alone. The URL is the submission prefix. A policy file has one URL for a witness, so the monitoring prefix is taken to be the same unless the operator names another. The connection follows SRV-410 and SRV-414; one option allows key exchanges without ML-KEM, another one `http` with a loopback address, which is refused without it, and every start MUST then warn. An answer has 10 seconds and a limited length, a redirect is not followed, and no other address is ever asked. All witnesses MUST be sent the same checkpoint, because a quorum needs signatures on one. After a failure the wait doubles, up to a minute. A log that does not grow and whose witnesses have all signed sends nothing. | [tlog-witness][witness], [tlog-policy][pol]; Own | Against an outside witness, and against section 21 |
| SRV-603 | A cosignature MUST be checked before it is stored or served. One MUST be refused if its time is more than an hour before that of the newest entry it covers, or before the clock of the log if that is earlier; if it is more than an hour ahead of that clock; or if the same key signed a smaller size at a later time. `verify` MUST check the stored cosignatures of the witnesses in the policy in force. | LIB-506; tlog-cosignature (the time does not go back); Own (the hour) | Own test |
| SRV-604 | On 409 with a size not above ours the service MUST send again with a proof from that size, once in a round. A second 409 is reported. | tlog-witness | Own test |
| SRV-605 | The log MUST become read-only at once, and say why in log and metrics, if a witness shows a checkpoint that carries a valid signature by a key of **this log** and that has a size above ours, or another root than ours at the same size. After a 409 with a size above ours the service MUST ask for that checkpoint at the witness's monitoring address. A 409 alone is a number without a signature: the service MUST report the witness and go on, because otherwise any witness could stop the log. After a 422 it MUST ask too. While the service runs, nothing is asked of a witness that signs. If the signature is of type `h'06'`, a line with that size and root MUST be written into the anchor file, so that SRV-702 holds at every later start, also when nobody shows the checkpoint again. With one of type `h'01'` alone the log is read-only as long as a witness shows it, and nothing is written: that key can be forged or stolen without the other one (SRV-222). The checkpoint MUST be printed, because it is evidence. | Own (D4) | A witness that invents a size; one that holds a newer checkpoint of this log |
| SRV-606 | A witness that does not answer MUST NOT delay registration, except at the start for the time of one answer (SRV-703). Under SRV-507 it delays receipts, not registration. It MUST NOT hold up another witness for longer than that either. | Own (D13) | Own test |
| SRV-608 | `/tlog/{n}/checkpoint` MUST answer with the newest checkpoint whose cosignatures satisfy the quorum of the policy, 404 if there is none yet, and `/tlog/{n}/checkpoint/newest` with the newest of all and the cosignatures it has so far. With `quorum none` both are the same. The quorum is that of the policy in force. After a change of the policy the checkpoints that count from before it are those that a witness signed last, and the last one with a quorum. The database keeps the sizes of these in small tables, so that a start does not read all checkpoints. A row that does not fit its checkpoint counts as absent, with a warning, and the next signature writes it again; `verify` reports it. | Own: a reader of the tile format looks at the first address only, and would find a checkpoint without its quorum there | Own test with a slow witness |
| SRV-609 | The metrics MUST show for each witness the size and time of its last cosignature. If the quorum is not satisfied for longer than a limit (10 minutes by default) while the log grows, that MUST be a warning. The metrics MUST count how often each witness was asked for a signature and gave none that can be used. That a witness shows no checkpoints is not counted: tlog-witness does not require it. They name a witness by its name and key id, which the policy has made public, and never by its address. | Own (D4) | Own test |
| SRV-610 | If the quorum cannot be satisfied by cosignatures of type `h'06'` alone, `policy sign` and every start MUST say so (LIB-281). The same holds if the witnesses with a URL are too few for the quorum: it can then never be satisfied. Two witnesses with the same name or the same address MUST be named too: the quorum counts both, and one operator can give both signatures. | Own (D19) | Own test |
| SRV-611 | The `witnesses` of a policy MUST be refused if they have a `log` line, a witness with the name of the log or with one of its checkpoint keys, or a URL that SRV-410 does not allow. | Own: the log is the one of the policy, and must not be its own witness | Own test |
| SRV-612 | Only one thing that a witness sends MAY stop registration: a checkpoint over another tree with a signature by a key of the log that is in force (SRV-605). No other answer MUST stop the service, make it read-only or hold up registration, whatever its status, form, length or time, and whenever it comes. | Own: otherwise any witness could stop the log | Each kind of wrong answer, at the start, after 409 and 422, and in place of a signature |

## 16. Start, backup, restore, succession

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-701 | Every start MUST be read-only until SRV-702 to SRV-704 are passed. | Own (D4) | Own test |
| SRV-702 | If the anchor file has a line with a larger size than the database, or another root for a size the database can compute, writing MUST be refused. | Own | Restored old file |
| SRV-703 | Each witness of the policy MUST be asked for its newest checkpoint of this log. SRV-605 applies to what it shows. A witness that only claims a larger size confirms nothing. All MUST be asked at once and once, for 10 seconds at most. A witness that does not answer then, or shows nothing although the log has a signature of it, MUST be reported. It does not stop a log that the anchor file confirms, because otherwise one silent witness could; it MUST be asked again until it answers, and SRV-605 applies then. | tlog-witness, "Monitor Retrieval Mechanism" | Restored old file, old anchor file, witness ahead |
| SRV-704 | Writing MUST wait until the anchor file or enough witnesses have confirmed the database. The anchor file confirms it if its last whole line is the database's newest checkpoint or the one directly before; the second is what a crash between commit and anchor leaves, and the missing line is then added. Witnesses confirm it if the newest checkpoint that they hold is **the newest of the database**, with a signature of the log and their own, and if they are enough for the quorum of the policy. With `quorum none`, every witness with a URL has to show it: one that shows nothing can know more. One witness alone is not enough: it can be slow, and then it knows as little as an older copy of the database. An older checkpoint of ours confirms nothing for the same reason. Until enough have answered, the log gives receipts and registers nothing, and it MUST name the witnesses that are missing and say what the operator can do. A new anchor file then begins with that checkpoint, and the old one is kept as SRV-712 says; if none can be written, the log stays read-only. Without either, the operator can give a signed `override` statement for exactly this size and root; it is the next entry. It helps only when the anchor file is missing or behind. If the file or a witness knows a larger size or another root (SRV-702, SRV-703), nobody can let this log go on. `override next` MUST refuse in that case and when the log is confirmed; else it MUST say why nothing confirms it. | Own | Own test for each case |
| SRV-709 | The path of the anchor file MUST be chosen at `init` (`--anchor`) and stored in the database, so that an older copy of the database still finds the newer file. The option `--anchor` of `serve` and of the `apply` commands names another place. The default is beside the directory of the log. If the file is on the same file system as the database, `init` and every start MUST say that one disk or one snapshot can take both. | Own (D4) | A restored older directory with the newer file in place; the warning |
| SRV-710 | A process MUST lock the anchor file before it reads it, and keep the lock while it can write. Before each commit and before each line it MUST check that the file still is at its path and has the length it left; if not, it MUST stop. Two copies of a log name the same file, and the lock of SRV-305 does not see a copy. | Own | Two services on two copies of one directory; a line added by somebody else |
| SRV-711 | With `--anchor`, a file that still is at the stored path MUST be locked and compared too, and counts as in SRV-702. | Own: another place must not hide what the first file knows | An older copy, with `--anchor` at a new place |
| SRV-712 | An anchor file is evidence. No command MUST write over one or delete it. When an `override` starts a new file, the old one MUST get a name that nothing has yet. | Own | A second attempt after a crash between the two steps |
| SRV-705 | `backup` MUST make a consistent copy while the service runs, and `verify` MUST accept the copy. It MUST leave out the record of SRV-308: that says what was compared in another file, perhaps on another disk. So the first start of the copy compares every entry before it answers. | Own | Own test under load; a copy whose oldest entry is wrong does not start |
| SRV-713 | `backup --keep N` MUST make the copy in a new directory below `--out`, named by the time, and MUST check it as `verify` does before it deletes anything. Then it MUST delete the copies with the fewest entries, and of those with as many the oldest, so that N are there. It MUST delete only a directory that has such a name, a file that says that `--keep` made it, and no other file than a copy has, and only if the new copy has all its entries: so copies from before entries were lost stay, and so do those of another log. It MUST say what it left alone. What a run that was killed left MUST be deleted by the next one. A directory `--out` that others can write to, or that belongs to another user than this one or root, MUST be refused. | Own | Own test: each case |
| SRV-706 | `restore` MUST take missing entries from a follower or an export, and MUST check them against the newest checkpoint known before the log is written to again. | Own | Restore to a smaller size, then repair |
| SRV-707 | If entries are lost, the log MUST NOT be continued. `successor` makes a new log with a new number, origin, checkpoint key and receipt key. | 9943 9.4.2 (new credentials) | Own test |
| SRV-708 | A planned succession MUST end the old log with a `successor` statement (new origin and keys). The new log's entry 2 MUST be a `predecessor` statement with the old log's final checkpoint and its cosignatures. The old log then refuses every entry and stays readable. | Own | Own test |

## 17. Removal of a body

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-801 | Only if the policy says `removal`, and has said so in every policy since entry 0. `init --allow-removal` announces it in the first policy. A later policy that turns it on MUST be refused, when it is applied, at every start and by `verify`; one that turns it off holds for good. As long as a version has no command `remove`, its help and its documentation MUST say so. | Own (D7) | `policy_transitions` in `service.json`; a log with such a policy in it |
| SRV-802 | Only by a `removal` statement signed by an operator key, naming entry and a reason of a fixed list: `law`, `court`, `mistake`. It MUST NOT describe the content. | Own (D7) | Own test |
| SRV-803 | The body MUST be deleted from the database, its journal included. The entry, the tree, the time and all receipts stay. | Own (D7) | The bytes are not in the files afterwards |
| SRV-804 | `/entries/{id}/statement` then answers 410; `GET /entries/{id}` still gives a receipt, without `sub`. | Own | Own test |
| SRV-805 | `verify` MUST list removed entries as not checked, not as errors, and only if a `removal` statement names them. | 9943 5.1.1.2 is not met for this entry | Own test |
| SRV-806 | Service statements MUST NOT be removable. | Own | Own test |

## 18. Operation

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-901 | Commands: `try`, `init`, `serve`, `policy`, `keys`, `backup`, `restore`, `verify`, `follow`, `search`, `export`, `successor`, `remove`, `override`, `witness`, `cert`. | Own | Help text |
| SRV-902 | An unknown setting, or one of the wrong type, MUST stop the start. | Own | Own test |
| SRV-903 | `iss`, `sub`, certificates, tokens and addresses MUST NOT be in metrics. Logs MUST NOT hold statements or tokens. | Own | Own test searches the output |
| SRV-904 | Metrics MUST include: entries; refusals by first word, and those of each limit for clients; these limits; addresses forgotten too early (section 13.1.1); queue; commit time; age of the newest cosignature of each witness; free disk; read-only and why; entries that the running check has not come to, and when the last whole check ended (SRV-308); entries that wait for a receipt (SRV-516); numbers that could not be read; when each certificate ends, if there is one. | Own | Own test |
| SRV-905 | The database MUST hold a format number. An older program refuses a newer one. A newer program that only reads MUST take every format since 6, that of 0.1.0, and MUST write nothing. It converts the log in one transaction, without reading the entries, before it first writes: at a start of `serve`, or by a command that changes the log. It MUST say so then. A log that nothing confirms (SRV-704) MUST NOT be converted, except by `restore`, in the step that adds the lost entries. Format 7, of 0.2.0, has the tables `cosigned`, `quorum`, `restored` and `state` in addition; all tables of a format are made together. The documentation MUST say how to make a backup first. | Own | Own tests: a log of 0.1.0 is read, converted and goes on; a kill leaves one format or the other; `serve`, `verify`, `backup`, `policy` and other commands refuse a log with a higher or a too low number, and change nothing |
| SRV-906 | The entry rule, the tree and the form of service statements MUST NOT change within a log. From 0.1.0 on, a program MUST open every log, anchor file, key file and state of a witness that a released version made, or MUST have a command that converts it (SRV-905). What an entry was accepted for stays a reason to accept it: a stricter rule holds for new entries only. A later version MAY add types and versions of service statements. Each statement is read by the form that it names, and what is logged MUST NOT be read in another way. A program MUST refuse a log with a type or a version that it does not know, and MUST say so. | Own (D2) | A log and a witness of every released version from 0.1.0 on, in CI |
| SRV-907 | `unsafe` MUST be forbidden in the crate. | Own | Compile-time |
| SRV-908 | If the policy asks for no witness, the start page MUST say so. `--help` and the documentation MUST say that a log has none unless its policy names them. The documentation MUST say what users have to trust the operator for, and whether an independent audit has been made. | Own (D16) | Own test |
| SRV-909 | `try DIRECTORY` MUST make a key of an issuer, certificates and a log for that issuer in a directory that is new or empty, and serve it on 127.0.0.1 only, with TLS. The name of the log MUST be `urn:scitt-server:try:` and a random UUID, so that the first entry and each receipt say what it is. It MUST give the next commands as they have to be typed. Started again, it MUST go on with the same log, however long that rested: it takes the clock for right, and makes new certificates at each start. The directory MUST be private. It MUST refuse every other log, and MUST NOT make one if the port is taken. | Own | Own test; the page runs the commands |
| SRV-910 | `init` MUST refuse a name that begins as that of a log to try. `serve` MUST refuse such a log on an address that is not a loopback one, without TLS, and behind a proxy. `verify`, `follow` and `export` MUST say what it is. | Own | Own test, each |
| SRV-911 | The help of `init`, `serve` and `backup` MUST have an example. After each error that ends a command, the program MUST print the address of the page that says what to do. | Own | Own test |

## 19. Open points

| No. | Point | Needed before |
|---|---|---|
| O-1 | The entry rule (LIB-302) after the working group has been asked. Logs made with 0.1.0 or later keep the rule of LIB-302 for good, whatever the answer is. Another answer would mean new logs, and verifiers that know both rules | Release 1.0 of the library |
| O-5 | Media types of service statements in new logs: `application/json`, or registered ones. A log made with 0.1.0 or later keeps `application/json` for good for the types that 0.1.0 has. It is a registered type and true of the payload, whose `type` and `version` say what it is; other types of statements can have another one | First public log |
| O-7 | One `GET /entries/{id}` over several logs of one service: the newest log first is assumed | Stage 3 |
| O-8 | Whether `sub` may be missing from a receipt after a removal (SRV-804): 9943 section 6 requires it | SRV-804 |
| O-10 | Access tokens: not planned. The signature and the policy already decide who may register, and limits by address and issuer (SRV-408) need no token | - |
| O-11 | Which algorithms a policy for US government use allows, and the choice of the cryptographic library (D17) | Stage 2 |

## Part 3: the program scitt-client

## 20. Post-quantum and keys in the client

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-101 | TLS as in SRV-414. `http` MUST need `--allow-http`, which holds for the addresses of LIB-602 only and MUST give a warning. A service without ML-KEM MUST be refused. The message MUST say that TLS 1.3 with ML-KEM could not be agreed on, that the statement was not sent, and which alert came: TLS does not tell a client more. The option `--allow-classical-tls` allows it for one call and MUST give a warning. | Own (D19) | A service for each group; one without ML-KEM |
| CLI-119 | `--require-post-quantum-certificate` MUST do what SRV-429 says. A service that has only a classical certificate MUST get no request, and the message and the word `no-post-quantum-certificate` in the JSON MUST say what is probably missing. If the authority of a certificate is not known, with or without the option, the message MUST say that a service with two certificates shows the one with ML-DSA. After `--resume` the state of the entry is then unknown. | SRV-429 (D24) | A service with both certificates, and with each alone; a resume; `http` |
| CLI-102 | `keygen` MUST make an ML-DSA-65 key if no algorithm is named, and MUST have ML-DSA-87 as a choice. For a classical one it MUST say on the terminal what it is. | Own (D19) | Own test |
| CLI-103 | `verify` MUST name the algorithm of each signature it checks (statement, each receipt, checkpoint, each cosignature) and say whether it is post-quantum. In the JSON output that is `signatures`, a list of objects with `part`, `algorithm`, `number`, `post_quantum` and, for a receipt, its number `receipt`. A signature of a checkpoint is not one of COSE, so it has no `number`; it has `by`, the name of who signed. A version that does not check checkpoints yet lists the first two only. | LIB-280 | Every mix |
| CLI-104 | In `verify` a classical signature MUST NOT count, unless `--allow-classical-signatures` is given. One of the issuer, or of a receipt without which too few services are left (CLI-153), makes `verify` fail with exit code 11, another than that of a signature that does not verify. The message MUST name the parts and that option, and what such a signature says MUST NOT be among what is proven. `--require-post-quantum`, which 0.1.0 has, MUST be accepted with a notice that it does nothing. | Own (D19) | Every mix |
| CLI-105 | `register` MUST ask for a post-quantum receipt by default, and so MUST `register --resume`. If none of the service keys given is ML-DSA, it MUST refuse **before** it sends the statement: an entry cannot be taken back. If the first receipt is classical, it MUST ask for one under a given ML-DSA key (LIB-616) before it judges the first, which can be under a key that was not given. Both requests share one deadline (LIB-622). | Own (D19) | A service with a classical key only; one with both |
| CLI-106 | If no post-quantum receipt comes after the statement was sent, and the classical one that came verifies under a given key, the program MUST say that the statement is registered, keep that receipt, and end with exit code 12. If no receipt could be checked, it MUST NOT say that the statement is registered: it says that nothing is proven and that an entry may exist, keeps no receipt, and ends as for a receipt that does not verify. | Own (D19) | A service that ignores `alg`, with and without its classical key given |
| CLI-107 | `--allow-classical-receipt` turns CLI-105 off for one call. Asking for a classical algorithm by name needs it too. | Own (D19) | Own test |
| CLI-108 | `fetch-keys` MUST also fetch `/keys` if the service has it, and store that signed statement byte for byte beside the keys. A service has none if it answers with a 4xx other than 408 and 429, or with 200 and another content type than `application/cose`: the program then MUST give a warning and store the keys as before. Any other answer without a statement MUST be an error. Keys that the statement calls withdrawn, or does not name, MUST NOT be stored among the keys of the service, and MUST be told. A key with an `alg` that the program does not know is skipped and counted. `verify --keys-statement FILE` uses it without a network, and checks its signature if `--operator-key` is given. Without an operator key the states in it are the service's word: "active" then proves nothing, and the program says so. | Own: SCRAPI's key set has no place for a state | A service with a retired and a withdrawn key; one without a statement; one with something else at `/keys` |
| CLI-110 | A `keys` statement with a lower `number` than one the user already has MUST be refused, and one with the same number and other bytes MUST be refused as a contradiction: somebody could hide a withdrawal by sending an old statement. A higher number is a contradiction too if a key of the known statement is left out (SRV-230), if a state or an `alg` changed in a way that SRV-236 does not allow, if the checkpoint key of SRV-237 is another one, or, if the number is the next one, if `previous` is not the entry of the known statement (SRV-206). A statement with another `name` or `origin` MUST be refused as one of another log. If a statement is known, a service that gives none (CLI-108) MUST be an error, and nothing is stored. Without an earlier one, or if the statement is the known one byte for byte, the program MUST say that it does not know whether this is the newest. If the number is higher, it MUST say no more than that the statement is newer than the known one. | Own | An old statement after a newer one; the same one again; each contradiction; `transitions` in `service.json` |
| CLI-109 | `verify` MUST NOT call an entry registered on the word of a withdrawn key alone. This holds also if the withdrawal is only the service's word: a doubt needs less proof than trust. The program MUST say since when the key is in doubt according to the operator, and MUST NOT take the `iat` of the receipt as evidence: whoever has the key writes that too. A fresh receipt settles it, or a cosigned checkpoint that covers the entry with witness times before that moment (CLI-117). If all signatures verify and the registration rests on a withdrawn key alone, the exit code is 13; `register` ends the same way after it asked for another receipt, and says that an entry may exist. Both MUST judge a receipt under a withdrawn key with the key as the statement gives it, so that they say this also to a user who no longer has the key among those of the service (CLI-108). If every given key that could sign the receipt is withdrawn, `register` MUST refuse before it sends anything, with exit code 3: an entry cannot be taken back, and no receipt could prove one. That holds for `--resume` too, because no answer could prove anything. The keys that could sign are the ML-DSA keys, with `--allow-classical-receipt` all of them, and with a named algorithm those of that algorithm. If the statement does not name the key of a receipt that verifies, the program MUST warn that the key is newer than the statement or is not a key of this log; the exit code does not change. A retired key is as good as an active one. | 9943 9.4.2; Own | A receipt under a withdrawn key, with and without what settles it |

### 20.1 Certificates of the issuer

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-120 | `sign --certificates FILE` MUST put the certificates of the file into the statement in place of the `kid`. It MUST refuse a first certificate for another key, and MUST warn if that does not name the issuer or if one is classical. | Section 3.10 | Own test |
| CLI-121 | `verify --issuer-root FILE`, in place of `--issuer-key`, MUST check the certificates by section 3.10 at the time of registration, if there is a receipt that verifies under a key that is not withdrawn, and else at the time of the machine. It MUST say which of the two it was. If several receipts count (CLI-152: `registered`), the time is the earliest of theirs. A classical signature in the path is treated like one of the issuer (CLI-103, CLI-104). It MUST say that revocation was not checked. It is not possible together with `--allow-nonconforming`. | Section 3.10, SRV-221, CLI-109 | A certificate that expired since; the receipt of another key; two receipts; a withdrawn key; a classical certificate |
| CLI-122 | If a receipt that counts gives a time more than an hour ahead of the clock of the machine, `register`, `fetch-entry` and `verify` MUST warn, with both times. The result MUST stay what it is: the time of an entry was never proven (SRV-727). | Own | Own test: under an hour, and over |
| CLI-123 | If a receipt that counts names a log to try (SRV-909), `register`, `fetch-entry` and `verify` MUST say among what is not proven that it proves nothing to others, with the word `log-to-try`, and in a warning, and `--text` MUST say it in its first line. The result MUST stay what it is, so that a newcomer learns the real commands. | Own | Own test |
| CLI-195 | `verify --subject TEXT` MUST compare the subject of the statement with TEXT, byte for byte, after the signature of the issuer. Another one, or none, MUST fail as a check that failed, with the word `subject`. Without the option the output MUST say among what is not proven, with the word `wanted-subject`, and in the first line of `--text`, that no subject was compared: an older statement of the same issuer is a good one too. | Own | Own test |

### 20.2 The signer command

The option `--signer-command PROGRAM` takes the place of `--key FILE`. PROGRAM
gives a signature by a key that this program never sees. [signers](signers/) says
how to write one, with examples.

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-140 | PROGRAM MUST be started without a shell and without arguments, with the environment of the caller. A name without `/` is looked up in `PATH`. It gets the message of section 3.8 on standard input, and nothing after it. | Own (D20) | Own test: the bytes; a name with characters that a shell would read |
| CLI-141 | `--public-key PEM` MUST be given with it. Every signature MUST verify with that key before anything is written (LIB-291). The exit code of `scitt-client` is then 4, and the message MUST name the two usual reasons: another key, and another message than the bytes that came. | Own (D20) | Own test: another key |
| CLI-142 | The time MUST be limited: 60 seconds, or `--signer-timeout`, at most an hour. PROGRAM is then ended, and MUST NOT be waited for longer, whatever holds its output open. Without a controlling terminal it has a process group of its own, and all of it MUST be ended. At a terminal it MUST stay in the group of the caller, because the system stops a process of another group that reads a PIN there; processes that it started are then not ended, and the documentation MUST say so. | Own (D20) | Own test: one that hangs and one that leaves a process behind, without a terminal; one that asks for a PIN and one that hangs, at one |
| CLI-143 | PROGRAM writes the bytes of the signature to standard output and nothing else, in the form of LIB-210. For ECDSA the DER form of LIB-292 MUST be taken too. Another length is an error that names both lengths. More than 16,384 bytes MUST NOT be read. | Own (D20) | Own test: base64, nothing, too much |
| CLI-144 | `--key` and `--signer-command` together, or neither, MUST be an error of the command line. | Own | Own test |
| CLI-145 | An exit code of PROGRAM other than 0 MUST be an error, whatever it wrote. Its standard error is that of the caller, so that it can say what is wrong and ask for a PIN. If it cannot be started, fails, is too slow or gives no signature, `scitt-client` ends with exit code 1 and the word `signer-command`. | Own (D20) | Own test |

### 20.3 Statements of others, receipts and digests

A statement with its receipts in label 394 is a *transparent statement* (9943 7):
one file, which needs nothing else but the keys that the reader trusts.

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-150 | `verify` MUST refuse a statement that breaks a rule of the SCITT level, with exit code 3, and name the rule. With `--allow-nonconforming` it MUST check one that can be read at the COSE level: signature, digest and receipts as always. It MUST then name the rule in a warning, and say that the statement is not proven to be one of RFC 9943. A receipt (LIB-236) MUST be refused all the same. `register` MUST have no such option. | Own | A tagged `iat`; no `kid`; a receipt as the statement |
| CLI-151 | `attach` MUST write a new file: the statement with the receipts that it has and those of `--receipt`, one or more, each once. It MUST refuse a file that is not a receipt, and MUST say that nothing was checked. A receipt with a tree that the program does not know MUST be taken, and so MUST every statement that `verify` takes. | LIB-233 | Own test; the entry stays the same |
| CLI-152 | `verify` MUST look at every receipt, those in the statement first and then those of `--receipt`, and MUST say of each: its number and file, the result, and the service with its key if one was found. The results are `registered`; `classical`: it verifies, and does not count (CLI-104); `withdrawn-key` (CLI-109); `no-key`: no key that was given is that of its service, so it was not checked; `unsupported`: a tree that the program does not know; `unreadable`; `invalid`. Of one that did not verify, what it says of itself MUST be under the name `unproven`. What a receipt proves and does not prove MUST carry its number. A statement with more than 64 receipts MUST be refused, also by `attach`: nobody signs label 394, so whoever passes a statement on can fill it. A receipt of scitt-ccf-ledger MUST be tried with each key of a service: its `kid` is the SHA-256 of the key's SPKI in hexadecimal digits, and not the thumbprint. | 9943 7 | Own test with every result |
| CLI-153 | `--service-key` can be there once for each service. `verify` succeeds only if at least one of them registered the statement, or as many as `--require-receipts` says. Two receipts under keys of one file, or with one name of the service, are of one service. A key in two files MUST be refused. The documentation MUST say that the program cannot know whether two services have one operator. | Own | Two services; two receipts of one; one name under two keys |
| CLI-154 | If a service key is given, a receipt that is `invalid` MUST make `verify` fail with exit code 4, also beside one that is good: one valid receipt MUST NOT stand for all. One that names a key that was given, and does not verify under it, is `invalid`; so is one whose proof is wrong. A result of `no-key`, `unsupported` or `unreadable` does not count, and is no failure of its own: label 394 is not signed, and whose such a receipt is cannot be known. A file of `--receipt` that cannot be read ends with exit code 3. | Own | A good receipt beside a changed one; beside one of an unknown service |
| CLI-155 | With several services, `--service-name` MUST be given for each or for none, in the order of the keys. A `--keys-statement` belongs to the service whose key it names, and to no other one; one that belongs to none is an error. | Own | Own test |
| CLI-156 | `sign` MUST take `--digest HASH:HEX` in place of a file, with `sha-256`, `sha-384` or `sha-512`, also written without the hyphen as container registries do. The length MUST be that of the hash. The program MUST warn that the digest was given and not computed, and also if it is the digest of no bytes. | LIB-201 | Own test |
| CLI-157 | `verify --digest` MUST compare a digest that is given with the one in the statement. One of another hash MUST be an error of its own: it cannot be compared. The output MUST say that no file was read, and that the digest has to come from the thing itself. | Own | Own test |
| CLI-158 | `inspect` MUST show a statement that can be read at the COSE level only, with the rule that it breaks, and what each receipt in a statement says of itself, also one with a tree that the program does not know. `receipts` stays their number, as in 0.1.0; the list is `stated_receipts`. | Own | Own test |
| CLI-159 | `sign` MUST refuse a subject that looks like a telephone number, an email address or a SIP address, with exit code 3 and the word `personal-subject`, before it signs. `--allow-personal-subject` takes it. The message MUST NOT repeat the subject. It is a guess by the form: `tel:`, `sip:`, `sips:` or `mailto:` at the start; one of them further on with an address behind it; a name, `@` and a host; `+` and 7 to 15 digits; ten digits grouped 3-3-4; nothing but 10 to 15 digits, unless they are a date and time from 2000 to 2099 (`YYYYMMDDhhmm`, with or without seconds). A version, a date, a UUID, a digest and a package URL are none. | Own: an entry is for ever | Own test, each kind and names that only look like one |
| CLI-179 | `sign` and `list sign` MUST warn if the subject, or the name of the series, has a UUID of version 1, 6 or 7: it holds the time at which it was made. Of one of version 8 the warning MUST say that it can hold one. Both MUST sign all the same: for a release such a UUID does no harm. The warning MUST NOT repeat the subject. | RFC 9562, sections 5.1, 5.6, 5.7 and 5.8; own: an entry is for ever | Own test, each version, and texts that only look like a UUID |
| CLI-180 | `register` MUST warn, by the rules of CLI-159 and CLI-179, of the subject of the statement that it sends, whoever signed it, also if the service refuses it. It MUST send it all the same. `register --resume` sends nothing, and gives no such warning. | CLI-159, CLI-179 | Own test: a person, a time, both, none; a refusal; a resume |
| CLI-167 | `sign` and the tools of `mcp` MUST refuse a content type with the parameter `scitt-list`, in every spelling, with exit code 3 and the word `content-type`, before they sign. It is kept for lists of files, from 0.5.0 on. | Own | Own test: upper case, spaces, quotation marks |

### 20.4 `mcp`: tools for an AI agent

`scitt-client mcp` is a server of the
[Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28) (MCP).
A program with a language model starts it and calls its tools. The model is not trusted:
it may have read a text that gives it orders. The user who starts the program decides
which keys count and what may be registered.

| No. | Requirement | Source | Test |
|---|---|---|---|
| MCP-101 | The program MUST speak version 2026-07-28 of MCP on standard input and output, one JSON-RPC message on a line, and MUST write nothing else to standard output. Each request of that version MUST name it. Another version MUST get the error -32022 with the versions that there are. | MCP | Own test; rmcp (`interop/tests/mcp.rs`) |
| MCP-102 | It MUST also serve clients that begin with `initialize`, for the versions 2025-11-25, 2025-06-18 and 2024-11-05. For any other version it MUST offer the first of these; 2025-03-26 is left out, because a server of that version has to take lists of messages. | MCP | Own test; rmcp |
| MCP-103 | A wrong message MUST get the error of JSON-RPC for it, and MUST NOT end the program. An unknown method gets -32601, and an unknown tool -32602. A notification MUST NOT get an answer. | MCP | Own test; fuzz target `mcp` |
| MCP-104 | A line of more than 262,144 bytes, or JSON with more than 32 levels, MUST be refused before it is parsed, and the rest of such a line MUST NOT be kept in memory. | Own | Own test; fuzz target `mcp` |
| MCP-105 | The tools, their descriptions, schemas and hints MUST be those of [contract/mcp.json](../contract/mcp.json), always in the same order. | Own | The list is compared with the file |
| MCP-106 | The tool that writes MUST be there only with `--allow-register`. Without it a call of it MUST get the answer for an unknown tool. Its description MUST say that an entry is for ever, and its hints MUST say that it is not read-only, destructive and not idempotent. | Own | Own test |
| MCP-107 | Calls MUST run one after the other. A call with the id of one that is still open, and a call when 32 already wait, MUST be refused. | Own | Own test |
| MCP-108 | While a call runs, messages MUST still be read. A call that is cancelled before it begins MUST NOT run, and MUST NOT get an answer. A registration that is cancelled before the statement is sent MUST NOT send it. A call that is cancelled while it reads a file MUST stop. When the input ends, every call counts as cancelled; one that has sent a statement MUST still wait for its receipt and keep it. | MCP | A call that waits; one that is cancelled while the signer works; the end of the input |
| MCP-109 | Keys, directories, the service and the rights of the agent MUST come from the command line only, and MUST be read once, at the start. If one is missing or wrong, the program MUST end at once. | Own | A file changed after the start; each option left out |
| MCP-110 | No tool MUST take a key, the name of a key file, the address of a service, or an argument that it does not name. | Own | Own test |
| MCP-111 | No answer MUST have a private key, the path of the key or the signer command in it. What a signer says MUST go to standard error only. | Own | All output of a run is searched |
| MCP-112 | Tools MUST read only regular files below a directory of `--dir`. Each step of a path MUST be opened from the one before, and MUST NOT be a symbolic link. `..` MUST be refused. On Linux, what is not a regular file MUST NOT even be opened. | Own | Links, `..`, a pipe, a directory, a path outside |
| MCP-113 | What the program writes to standard error for the user MUST be one line for each message, whatever a service sent. | Own | A line feed in the words of a refusal |
| MCP-120 | What somebody else wrote (names in a statement or receipt, words of a service) MUST be in a member `untrusted_text` only. It MUST be cut to 256 characters, and `truncated` MUST say so. Characters outside printable ASCII MUST be written as `\u{…}`, a line feed as `\n` and a backslash as `\\`. | Own | An order to a model, control characters and long texts, in every tool that reads |
| MCP-121 | The content of a statement MUST be given only on request, and up to 16,384 characters. | Own | Own test |
| MCP-122 | What the operating system or the library says about an error MUST be in a member of its own, `detail`, and not in `explanation`. | Own | Own test |
| MCP-130 | Every result MUST have `verdict` (`verified`, `not-verified` or `could-not-check`), `reason`, `explanation` and `keys` (`given-at-start` or `none`). The explanation MUST be a fixed text of the program. If neither a file nor a digest was compared, the explanation of `verified` MUST say so. | Own | Own test |
| MCP-131 | For a statement, `verified` MUST need a signature under a key that `--trust-issuer` gives for exactly the issuer that the statement names, or by certificates (MCP-136), and a receipt of a service of `--service-key`, by the rules of 20 and 20.3. An issuer without a key and without a certificate, no key of a service, no receipt, or none of a service that was named MUST give `could-not-check`. So MUST certificates that are not valid now, if no receipt that counts says when the statement was registered: they can have been valid then. A receipt that is wrong still gives `not-verified`. | Own | Each case |
| MCP-132 | A signature that does not verify under a key of an issuer that is named, a wrong receipt, another file or digest, a withdrawn key and a classical signature that was not allowed MUST give `not-verified`. | Own | Each case |
| MCP-133 | A key that a service sends about itself MUST NOT lead to `verified`. The tool that shows the keys MUST say of each whether it was given at the start. | Own | A service with another key than the one given |
| MCP-134 | If the name of an entry is a SHA-256 in hexadecimal and the statement that comes has another hash, the verdict MUST be `not-verified`. | LIB-302 | A service that sends another good statement |
| MCP-135 | The tools check no proof files (20.5). One in place of a statement or a receipt MUST give `could-not-check` with the reason `proof-file`, MUST NOT be called wrong, and the explanation MUST name `scitt-client verify --proof`. | Own | Own test, each tool that takes a file |
| MCP-136 | `--issuer-root NAME PEM` MUST make the certificates in a statement count, by the rules of CLI-121, for exactly the issuer NAME and for no other one: whoever runs the agent does not choose what it is given, so a certificate for another name of the same authority MUST NOT lead to `verified`. All certificates that are given for one name count together, and `--issuer-purpose` holds for all of them. A key of `--trust-issuer` that fits is taken first. A wrong certificate MUST give `not-verified` with the word of the commands (`chain`, `certificate-time`, `certificate-name`), but for the time as MCP-131 says. The tool that shows the service MUST say for each issuer whether a key or a certificate makes it count, and for which purposes. The result MUST have `certificates` as `verify` does. | CLI-121; the name: SRV-211 | Own test: another name, another authority, a purpose, the time of a receipt, no certificates |
| MCP-140 | A statement MUST be signed only if its subject begins with a text of `--allow-subject`, which MUST NOT be empty. The issuer is that of the start. | Own | Own test |
| MCP-141 | At most `--max-entries` statements MUST be sent in one run, 10 by default. One that is refused counts. | Own | Own test |
| MCP-142 | The statement MUST be saved below `--statements-dir` before it is sent. It MUST stay there unless it is certain that there is no entry. | Own | A refusal; an answer that cannot be used |
| MCP-143 | After a registration the file `ENTRY.scitt` there MUST have the statement with its receipt. | LIB-233 | `verify` reads it |
| MCP-144 | The result MUST say in `registered` whether there is an entry: `yes`, `no` or `unknown`. | Own | Each case |
| MCP-145 | If the statement cannot be signed, nothing MUST be sent and nothing kept. | Own | A signer that is not there |
| MCP-146 | A statement with the subject and the digest of one that this run has sent MUST NOT be sent, unless it is certain that there is no entry of the first. The result MUST name the entry of the first. | Own | After an entry, after a lost answer, after a refusal |
| MCP-147 | One registration MUST take 45 seconds at most, or what `--timeout` says: many clients give up after 60. | Own | The default is in the help |
| MCP-148 | `--certificates PEM` MUST put the certificates of the file into each statement that is registered, by CLI-120. They MUST be read at the start. A first one for another key or without the issuer among its names, one that is not valid now, and certificates with which the longest statement is too long MUST end the program there, before anything is for ever. The signer MUST NOT be asked for that. Before each registration the dates MUST be checked again, and if one is not valid, nothing MUST be signed or sent. | CLI-120 | Own test: a service that knows the issuer by an authority; another key, another name, one that ended, one that ends while the program runs, certificates that are too long |
| MCP-149 | A subject that CLI-159 refuses MUST NOT be signed or sent, with the reason `personal-subject`, unless the server was started with `--allow-personal-subject`. | Own | Own test, with and without it |
| MCP-155 | After a registration the result MUST have the warning of CLI-179 in `warnings`, which is empty without one. The description of the subject MUST say beforehand which UUID to take. | CLI-179 | Own test, with and without a time |
| MCP-150 | Search MUST read at most 8 files of 256 entries in one call, from the newest entry back. The result MUST say which entries it read, how many the log has, and where to go on. | SRV-432 | Own test |
| MCP-153 | If the service has no checkpoint that enough witnesses have signed, but shows a newest one (SRV-608), the search MUST say `no-witnessed-checkpoint`: there is a log, and the entries can be found later. | SRV-608 | Own test |
| MCP-154 | Search MUST also take a file below a directory of `--dir`, or a digest, but not both. Only its digest is used, and it MUST NOT be sent. | CLI-163 | Own test |
| MCP-151 | If there is no match, the explanation MUST say that this does not prove that there is none, also when the whole log was read. | Own | Both cases |
| MCP-152 | What a search finds MUST be marked as not checked, and also as not compared with the checkpoint. | Own | Own test |

### 20.5 Proofs with witnesses

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-111 | `fetch-proof` MUST fetch `/entries/{id}/tlog-proof` and store it only if it verifies for the statement and the policy file that the user gave (LIB-520): a log of that file signed the checkpoint, the path leads from the entry to its root, and the witnesses are enough. A file with `quorum none` asks for no witness. It MUST put the statement, with its receipts, into `extra` as the bytes of the file, so that one file has all that a check needs. What the service sent as `extra` MUST be left out. If the service says that the entry is there and its proof is not yet (204, SRV-431), the exit code is 6, and the output has the time of `Retry-After`: waiting helps. If it has none (404), the exit code is 10, and the program MUST NOT say that the statement is not registered. If the signatures are not enough without `--allow-classical-signatures` (CLI-116), the file is stored, and the output MUST call the proof classical and not proven, as `verify` does. | LIB-532; [tlog-proof][tp] (`extra` for data that the record hash needs) | Own test |
| CLI-112 | `verify --proof FILE --witness-policy FILE` MUST check the proof with the log and the witnesses of the policy file, and name each witness with its time. Without `--statement` it takes the one in `extra`; what is there is not signed as such, and is believed no more than another file. The proof MUST be for the entry of the statement that is checked. An unsatisfied quorum MUST fail with the exit code 14, and MUST name the witnesses that did sign. A policy file without a `log` line MUST be refused. No consistency proof is needed: the path leads to the root that the witnesses signed. | LIB-521, LIB-522 | 2 of 3 with each set of witnesses; a fault in each part of the file |
| CLI-113 | The witness policy is a file of the user. `fetch-witness-policy` MUST be able to make one of the log's own policy (`/policy`) and of the checkpoint key of type `h'06'` in its keys (`/keys`). It MUST then say that a dishonest log would name witnesses that suit it. From the log's text it MUST take only `witness`, `group` and `quorum` lines; comments are left out, and any other line, such as `log`, makes it refuse the text. With `--operator-key` it MUST check the signature of both. It MUST store the signed policy statement beside the file, and compare it with one that the user has (`--known-policy`) by the rules of CLI-110 for the number, the log and `previous`. Without one, or if it is the same, it MUST say that a newer one can exist. | Own | Own test |
| CLI-114 | The program MUST say how many dishonest witnesses are enough to hide a second log from a satisfied quorum: the smallest number that two sets of witnesses share if each satisfies it, which is 2k - n for k of n. Key lines with the same name are one witness here: one operator has them. If the number is 0 or less, or with `quorum none`, the program MUST NOT say that there is one log only. It MUST NOT say more than that number in any case: a witness that the operator of the log runs is a dishonest one if the operator is. For a quorum made of groups it MAY say that it does not know the number. | LIB-523, LIB-524 | 1 of 2, 2 of 3, 3 of 4, `quorum none`, a group of groups, 2 of 2 keys of one witness |
| CLI-115 | The output MUST say what the signature of a witness means, and MUST say that it says nothing more: the witness saw this checkpoint, and it extends the last one that the same witness saw. It says nothing about the entries, about whether the log kept to its policy, or about the times in the log. The time beside a witness is the word of that witness. | tlog-witness; Own | Own test |
| CLI-116 | The rules for classical signatures (CLI-104) hold for the proof, too: a log of the policy file has to sign the checkpoint with ML-DSA, and the witnesses that sign with ML-DSA have to be enough by themselves. Else the proof does not count, and the exit code is 11, unless `--allow-classical-signatures` is given. | LIB-281 | Own test: a classical log key, a classical quorum |
| CLI-117 | A proof settles a receipt under a withdrawn key (CLI-109) if the checkpoint is signed by the checkpoint key that the keys statement of that service names, and if witnesses with times before the doubt are enough by themselves. With `quorum none` it never does. | CLI-109 | Own test: times before, after, and mixed |
| CLI-118 | A quorum counts keys, as tlog-policy defines it, and one operator can have several under one name. The program MUST say how many different names the witnesses that signed have, and MUST warn if that is fewer than the keys. | tlog-policy: a group counts its members; Own | Own test: two keys under one name |

### 20.6 Entries of a log

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-160 | `fetch-entry` MUST fetch the statement of an entry and a new receipt for it, and MUST save both in one file (CLI-151). It MUST save nothing unless the receipt verifies for this statement under a key of `--service-key`, by the rules of `register --resume` (CLI-105, CLI-106, CLI-109). The output MUST say that the signature of the issuer was not checked. | LIB-233, SRV-430 | Own test: the file goes through `verify`; a receipt under another key |
| CLI-161 | If the name of the entry is a SHA-256 in hexadecimal and the statement that comes has another hash, the exit code MUST be 4, with the word `other-entry`. If the service gives no statement for the name, it MUST be 10, with `no-entry`. | MCP-134 | Own test of both |
| CLI-162 | `--statement FILE`, in place of the name, MUST ask for the entry of this statement. The receipts that it has MUST stay in the new file. | Own | Own test |
| CLI-163 | `find` MUST look in the public statements (SRV-432) for entries by issuer, by subject (exact, or with `*` at its end by its beginning), and by a file or digest, from the newest back. An entry MUST fit all that is given. The digest of a file is made on this machine, and no request MUST depend on what is looked for. For the same question it MUST find what the tool of MCP-150 finds. | Own | Own test: each option, two together; the command and the tool on one log |
| CLI-164 | `find` MUST read the newest 4096 entries, or as many as `--newest` says, or with `--all` the whole log. The output MUST say which entries were read, how many the log has, and where to go on. If nothing fits, the exit code MUST be 10, with `no-match` only if the whole log was read, and else with `not-all-read`. The message MUST NOT say that there is no such entry. | MCP-151 | Own test |
| CLI-165 | What `find` shows MUST be marked as not checked. If an answer fails after others were read, the output MUST have what was found before, and where to go on. | MCP-152 | Own test: the third file is missing |
| CLI-166 | If more than one file has to be read and standard error is a terminal, `find` MUST say there how many entries it reads, and about how many bytes that is. | Own | By hand |
| CLI-168 | `find --since N` MUST read the entries from index N on, and nothing older. The output MUST have `next_since`: the size of the log if one run read all of them, else N again, so that a timer misses none. `--before` MUST go on with those that a limit left out. If nothing fits, the exit code MUST be 10, with `nothing-new`. It MUST have the root of the log with it, as `N:ROOT`, and the next run MUST compare that with the checkpoint of size N: another root MUST end with exit code 4 and `other-log`, and a warning MUST come if the service shows no such checkpoint, or if a number other than 0 has no root. The output MUST have the size and root of the log as `newest`. The help MUST say that this is only what the service says itself. If the log has fewer than N entries, it MUST be 4, with `older-log`. | Own | Own test: a limit, a file that is missing |

### 20.7 `list`: many files in one statement

The form of a list, of its statement and of a proof is that of section 24.

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-170 | `list make` MUST write a new list that only its owner can read, with a line for each file in the order given. The name MUST be the last part of what the user wrote, unless `--keep-paths` is given: a directory can have the name of a person. The list MUST get its name in one step, when all of it is on the disk, and MUST NOT take the place of a file. The random numbers are those of the cryptographic library; if it has none, there MUST NOT be a list. A file that is not a regular one, or that changes while it is read, MUST end the command without a list. A list without files is one. | LIB-902; Own | Own test: a kill at many moments; a pipe; the same files twice |
| CLI-171 | `list sign` MUST read the whole list from the disk before it signs, and MUST refuse one that breaks a rule, with the number of the line. The time is that of the machine. The help MUST say that a number is signed once. CLI-159 holds for the name of the series. | LIB-910 to LIB-912 | Own test |
| CLI-172 | `list prove` MUST write the proof for one name, in a file that only its owner can read. `--names-from FILE` MUST give the name without the command line. It MUST refuse a statement that is not about this list. If the statement has no receipt in it, it MUST warn. | LIB-920 | Own test |
| CLI-174 | `verify --list-proof` MUST check the file or digest with the proof (LIB-921), and the statement in it as any other, with its receipts and those of `--receipt`. It MUST NOT end well without a receipt that counts: a list alone says nothing about a log or a time. It MUST show the series, the number, the time, the name and the line, and MUST say that the list can lack a file. | LIB-922 | Own test: each part changed; no receipt; no service key |
| CLI-175 | `list remove` MUST remove all names or none, and MUST put the new list in the place of the old one in one step, when it is on the disk. It MUST refuse a link, and MUST NOT run beside another command that writes the same list. `--names-from FILE` MUST give names without the command line, and the output MUST NOT have a name: it says how many lines were removed. | LIB-930, LIB-931 | Own test: a kill at many moments; each file that is left is searched |
| CLI-176 | It MUST say that the file, its proof and the copies of the list in backups are still there. | LIB-932 | Own test |
| CLI-177 | `list check` MUST take statements about lists of one series, check the signature of each, and find a number that is missing between them and a number with two different lists (LIB-940, LIB-941). Each MUST end with exit code 4, and MUST name the numbers and the files. It MUST say that it cannot see a list that is missing at the end, and that it checked no receipt. CLI-104 holds. | Own | Own test: a gap, two lists with one number, a new key |
| CLI-178 | [lists/check-proof.sh](lists/check-proof.sh) MUST check a proof up to the digest that was signed with `sha256sum`, `xxd` and `jq` alone, so that nobody needs a program of this project for it. It MUST look at the form of each number and hash of the proof before it computes with it. If one of the three is not installed, it MUST say so, with another status than for a wrong proof. | Own | Own test runs it |

### 20.8 `list close`: the next list of a series

For a timer: it does in one run what `list make`, `list sign`, `register` and `attach` do.

| No. | Requirement | Source | Test |
|---|---|---|---|
| CLI-190 | `list close` MUST make the next list by CLI-170, sign it by CLI-171, send it, and check its receipt as `register` does. Without files, and without `--files-from`, it MUST make no list and MUST only send those that wait. The other `list` commands MUST take its files as they are. | Own | Own test: two runs, an empty list, a run without files |
| CLI-191 | All that it knows MUST be in `--directory`, for its owner only: `N.list`, `N.statement` and `N.scitt` for the list N, and `series.json` with the issuer and the series. Another issuer or series MUST be refused. A second command in the same directory MUST be refused (`busy`), and MUST change nothing. The number of a new list MUST be higher than that of each file there. | Own | Own test: two commands at once, another series |
| CLI-192 | The signed bytes MUST be on the disk before they are sent, and MUST be sent again without a change until there is a receipt that counts. Lists that wait MUST be sent from the oldest on. If the service refuses one, the next one MUST be sent all the same; after any other failure none. The exit code is that of `register` for the first failure. The output MUST have in `closed` the number of the list of this run, also if it could not be sent, in `registered` those that got a receipt now, and in `waiting` those without one. `--timeout` holds for all of them together. | Own | Own test: a service that is away, a refusal, a wrong receipt; the bytes are compared |
| CLI-193 | A run that is interrupted MUST leave nothing that stops the next one, which MUST finish what is there. A file that cannot be read MUST end the run without a list, and its number stays free. | Own | Own test: each file that can be left |
| CLI-194 | `series.json` MUST hold its own inode number. If it has another one, or if it is missing beside lists, the directory was restored or copied and can be older than the log: no list MUST be made (`restored`) until the user gives a number with `--next-number`, which MUST be higher than that of each list there. The documentation MUST say that an image of a whole disk is not noticed. | Own: a number is signed once | Own test: a copy, a missing file, a number that is taken |

## Part 4: the witness

## 21. `scitt-server witness`

A witness keeps, for each log it knows, the last checkpoint that it cosigned, and
cosigns a new one only if that extends the last. It never sees entries. This
mode lets two operators witness each other's logs. The protocol is
[tlog-witness][witness] v1.1.0. `witness init` makes the keys and an empty state,
`witness serve` runs it, and `witness evidence` prints what WIT-108 keeps.

### 21.1 Rules

| No. | Requirement | Source | Test |
|---|---|---|---|
| WIT-101 | The witness MUST serve `POST {prefix}/add-checkpoint`, and `GET {prefix}/{origin hash}/checkpoint` with the last checkpoint it cosigned, the signatures of the log that it verified and its own cosignatures; 404 if there is none. The origin hash is `H(origin)` in lowercase hexadecimal. The optional `sign-subtree` is 404. | tlog-witness | An outside log and an outside client |
| WIT-102 | It MUST know its logs from a file of `log` lines as in [tlog-policy][pol], with key line and, if known, URL. No quorum line is needed. A file with more than 32 such lines MUST be refused, as in LIB-520, and so MUST one that is longer than 262,144 bytes: the witness must not go on with a part of it. If the file has a line of type `h'06'` for an origin, only lines of that type count for this log: for the signature of a request, for the state and for a fork. Another line is then one by an unknown key. Lines of type `h'01'` count only for a log that has no other, and every start MUST warn and name that log. If the stored checkpoint of an origin does not verify with the keys that count, the start MUST be refused: another log would go on under the name of the first. A log that is taken out of the file and put back later MUST keep its state. | tlog-witness; tlog-policy; the rest: Own (D19) | `classical-signature-alone` and the run `classical`; refused start; a log taken out and put back; 33 lines; one byte too many |
| WIT-103 | It MUST cosign with ML-DSA-44, type `h'06'`, and with Ed25519, type `h'04'`, too only if such a key was asked for (`witness init --classical-witness-key`); every start MUST then warn. All its keys MUST have one name. Its keys and its name MUST NOT be those of a log it knows. | tlog-witness and tlog-cosignature (SHOULD use ML-DSA-44); as a condition, and the name: Own (D19) | Refused start |
| WIT-104 | The checks and answers MUST be those of section 21.2, in that order. | tlog-witness; the order: Own | `witness.json` |
| WIT-105 | The new checkpoint, with the signatures of the log and its own cosignatures, MUST be on the disk, synced, before the answer leaves. Comparing with the last state and storing the new one MUST be one step, also for two requests at once. It MUST replace only the state that was compared: if the database has another one, somebody else has written to it, and nothing is stored. Then, and if storing fails, SRV-306 holds. | tlog-witness; the state that somebody else changed: Own | Two requests at once; a store that fails; a state changed by another connection; a process killed at random moments, 300 times by default, whose state is then not behind an answer. A kill does not lose what the system has not written to the disk yet, so no test shows a missing sync |
| WIT-106 | The time in a cosignature MUST NOT be before that of the last one for the same log, nor more than 366 days after it, nor after the year 9999. Else the answer is 503, and the log line says which it is. The second limit stops a clock that jumped, or a time in milliseconds, before it is stored. For a log that was silent for longer, the operator can confirm the clock with an option of the start (`--confirm-clock`), which MUST warn. If a time that is too late was stored, the operator MUST wait or make a new witness key and name; the documentation MUST say so, and that the state is not to be edited. | Follows from what a cosignature states in tlog-cosignature: the largest tree seen as of that time; the limits and the 503: Own | `clock-back`, `clock-far-ahead`; own test |
| WIT-107 | A witness that starts from an older copy of its state could cosign a second version of a log. At the start it MUST therefore fetch the checkpoint of each log with a URL: `<URL>/checkpoint`, and `<URL>/checkpoint/newest` if the log has it (SRV-608). If one carries a valid cosignature of its own for a larger size, for the same size with another root, or with a later time than that of the state, it MUST NOT cosign for this log until the operator has made a new witness key and name; it MUST keep that checkpoint, so that this holds at every later start. Until the log has answered, the witness MUST NOT cosign for it, MUST report it, and MUST ask again: a log that is silent could hide an older copy. The answer has to be a checkpoint of this log without a false signature in the name of the witness. Three choices of ours let the witness sign although an older copy is not ruled out: (1) A checkpoint without a cosignature of the witness is an answer, also if the witness has a state for the log, because a log need not show cosignatures. The witness MUST then warn once at that start. (2) 404 at both addresses is an answer if the witness has no state for the log, because a new log can wait for its first cosignature. If it has a state, this is no answer. (3) At `/checkpoint/newest` every 4xx but 408 and 429 says that the log does not have this address. An answer is limited to 10 seconds and 262,144 bytes, and a redirect is none. The other logs do not wait. A log without a URL is not asked, and every start MUST say so. The documentation MUST say that this finds only what the log shows, and that the state is not to be restored from a backup. | tlog-cosignature (all that one cosigner signs is consistent, and its name identifies it); what counts as newer or as an answer, the three choices, and the waiting: Own | An older copy of the state, for each kind of newer; a log that does not answer, or shows something else; a log that shows no cosignature |
| WIT-108 | The witness MUST keep the first fork (LIB-536) of each log for good, count all of them in the metrics, where the count begins at 0 at each start of the witness, and print it with `witness evidence`. Of the checkpoints that LIB-536 does not call a fork it MUST keep the last 16 for each log, one for each size and root, as possible evidence, and MUST NOT call them a fork: the proof can be wrong. They are kept as well as possible only: anybody can send good checkpoints of the log with a wrong proof and so push older ones out. That cannot happen to the first fork. | LIB-531; tlog-witness ("MAY log the request") | Own test |
| WIT-109 | Nothing MUST be stored or counted for a log before its signature is checked. Checkpoints are public, so anybody can send an old one again; that MUST NOT keep the log from its answer. If the checkpoint is the last one again, with the same text and in the second of its cosignature, the answer MUST be 200 with the stored cosignature lines, without signing or storing. The witness MAY answer 429 if there was more than one request in a second for the log, but only where the answer would be neither 200 nor 409. Ours does so for a checkpoint with a wrong proof that it does not have yet, if it has stored another one for the log in the same second; it then stores nothing. A fork MUST be kept all the same. | Own; tlog-witness (no other authentication) | `same-again`; an old request sent again and again beside a log that grows, and beside one that does not and asks again for its lost answer |
| WIT-110 | SRV-410 to SRV-419 and SRV-425 to SRV-429 (connections) and SRV-508 (key files) hold for the witness. For the connections to logs, `https` and SRV-414 hold. The option `--allow-classical-tls-to-logs` allows key exchanges without ML-KEM, and `--allow-http-to-logs` allows `http` with a loopback address in numbers. Every start MUST then warn. | Own (D19) | Own test |
| WIT-111 | The documentation MUST say: a witness run by the operator of the log adds nothing; with two operators who witness each other, a log has a quorum of 1 of 1, and the other operator alone can help to hide a second log; and a witness does not judge what is in the log. | LIB-523 | Review |

### 21.2 Answers to `add-checkpoint`

| Check, in this order | If it fails | Body |
|---|---|---|
| The body has at most 131,072 bytes | 413 | - |
| The body has the form of the protocol, at most 63 proof lines and 64 signature lines, and an old size not above the size of the checkpoint | 400 | - |
| The origin is known | 404 | - |
| There is no extension line, or the keys of the log that count sign it: type `h'06'` does not | 400 | - |
| A signature by a key of the log that counts (WIT-102) is there, and all by such keys verify | 403 | - |
| The old size is that of the last cosigned checkpoint, 0 if there is none | 409, `Content-Type: text/x.tlog.size` | The size of the last one in decimal, LF |
| The root of size 0 is `H()` | 422 | - |
| With equal sizes the roots are equal | 422 | - |
| The proof is empty if the old size is 0 or the sizes are equal, and else leads from the last root to the new one | 422 | - |
| The clock is neither behind the time of the last cosignature nor too far after it (WIT-106) | 503 | - |
| The log has answered since the start, and has shown no newer cosignature of the witness (WIT-107) | 503 | - |
| None | 200 | The cosignature lines |

Where the body is `-`, it is a line of text for people and no part of the
interface. Outside the table are 408 for a body that comes too slowly, 503 if too
many requests wait, 429 (WIT-109), and 500 if the state could not be stored: the
witness then stops (WIT-105).

The last check comes after the others, so that a fork is found and kept while a log
has not answered. The size in a 409 is then that of the state.

A request with the last size and root is cosigned again, with a new time. In the
same second the answer is the stored one (WIT-109).

A witness need not learn that a log of `scitt-server` changed its keys: the key of
type `h'06'` never changes (SRV-237), and a line of type `h'01'` does not count
beside it. A log that is known by `h'01'` alone stays so: if a line of type `h'06'`
is added to the file, the stored checkpoint does not verify any more, and the start
is refused.

Extension lines are refused because an outsider could add any text to a checkpoint
that the log did sign, and the witness would store and serve it. tlog-checkpoint
advises logs against them.

Signature lines by other keys are ignored and not stored, also one that has the
name and key id of the witness itself.

tlog-witness gives the statuses 400 (for an old size above the new one), 403,
404, 409 and 422, and leaves open in which order the checks are made and what
the answer to a body of another form is. The order, 413, 503 and 400 for the
form and for extension lines are ours. 131,072 bytes hold 63 hashes and 16 signatures of 5,000 bytes:
signed-note asks a reader to take at least 16, and says that a post-quantum one
can have nearly 5 kB.

A root of size 0 that is not `H()` is 422 here, as tlog-witness says, and not
`note` as in LIB-503. Such a checkpoint is not kept as evidence: no reader takes
it.

## Part 5: the conformance program

## 22. `scitt-conformance`

A program that tests any transparency service from outside against
[RFC 10103][10103] (SCRAPI), and the receipts that come against RFC 9942 and
RFC 9943. It is a crate of its own and not a command of `scitt-client`: it sends
wrong requests on purpose, which a client for users must not do, it has to show
what the library hides (the headers and bytes of each answer), and whoever tests a
service needs none of the client's commands. It is not published on crates.io yet.

### 22.1 Rules

| No. | Requirement | Source | Test |
|---|---|---|---|
| CNF-101 | Each check MUST name one requirement: document, section, whether that is a MUST, a SHOULD or a statement without such a word, and the requirement in a sentence. The list is section 22.2; `--list` prints it and sends nothing. | Own | The list here is compared with that of the program |
| CNF-102 | The result of a check MUST be `pass`, `fail`, `allowed` or `not-tested`. A failure MUST say which answer broke the requirement. A check that nothing in the run could show MUST be `not-tested` with the reason, and never `pass`. | Own | A run without a statement |
| CNF-103 | The report MUST be there as text and as JSON. The exit status MUST be 0 if no requirement is broken, 1 if a MUST or a statement is (with `--strict` also a SHOULD), 2 for the command line, 3 for a file or the URL, 4 if the service does not answer, 5 if nothing is broken but a part was not tested, because the statement got no receipt or the service was too busy. | Own | Own test of each |
| CNF-104 | The program MUST take a signed statement (`--statement`), or the key and name of an issuer (`--key`, `--issuer`), because every service has another policy. If the service refuses the statement, that is no fault: the checks that need a receipt are `not-tested` and the status is 5. | 10103 1.1 (policies are out of scope) | A service that refuses it |
| CNF-105 | A run MUST NOT register more than the one statement, which can be two entries if the service answers with 202 and does not know a statement again. It MUST say so before it sends, and with `--key` also how many statements with a good signature but without a header of RFC 9943 section 6 follow, because a service with a loose policy registers them, too. It MUST list the entries that were made. Everything else that it sends to `/entries` is something a service has to refuse; what is registered all the same MUST be listed apart. Without a statement it registers nothing. | Own | The size of the log of scitt-server before and after; a service that registers all of them |
| CNF-106 | The program MUST send requests to the host of `--url` only: it follows no redirect, and a `Location` on another host fails unless `--public-url` names it. If the key set is answered with a redirect, the run ends with the status 3 and names the other URL. It MUST wait as `Retry-After` says before it asks a busy service (429, 503) again. If that is over 15 seconds, or longer than `--timeout` for a receipt, or the service is still busy at the third try, it MUST send nothing more: the rest is `not-tested`, and the status is 5. It MUST NOT look for the rate limit unless `--rate-limit-requests` says how many requests it may send. | Own; 10103 5.1 | Own test |
| CNF-107 | A changed statement is a test only if the service accepts the unchanged one, so these checks MUST come after its registration. A service may answer a wrong statement with 202 and give 404 at the `Location`: that counts as refused. | 10103 2.4.3 | A service that does so |
| CNF-108 | A receipt MUST be verified with the keys that the service gives. That tests the service, and is no proof that the log is honest. For a tree of RFC 9162 no document says what the entry is: the program MUST try the SHA-256 of the statement with an empty unprotected header (LIB-302) and that statement itself, and say which one fits. If none does, the check fails and says that another rule is possible; `--entry-rule other` makes it `not-tested`. For the tree of section 5.4 the rule is fixed. | 9942 5.2.1; 9943 6.3; Own | Each rule |
| CNF-109 | With `--allow CHECK` a failure of that check MUST be `allowed` and not count, and the report MUST say when the option is not needed. | Own | Own test |
| CNF-110 | Every check MUST be able to fail: for each there MUST be a service with one fault on purpose at which exactly the expected checks fail, and the same service without a fault MUST pass. | Own | Own test of the whole list |
| CNF-111 | TLS as in CLI-101: ML-KEM is needed unless `--allow-classical-tls` is given. `http` needs an option with a name, also for a loopback address: `--allow-http`, which allows no other address, and `localhost` only if that name has loopback addresses only. `http` to another machine needs `--allow-http-on-network`, and then `transport` fails. Both MUST give a warning. `--require-post-quantum-certificate` is that of CLI-119. | 10103 4.4.1.2; Own (D19) | Own test |
| CNF-112 | The program MUST run in CI against scitt-server, where no check may fail, and against scitt-ccf-ledger, where only the departures named in `scripts/interop-ccf.sh` and a SHOULD may. | Own | CI |
| CNF-113 | No answer may hold or crash the program: of an answer it reads 1 MiB, of a key set the first 256 keys, and it asks for the first 16 one by one. The report MUST say when it left something out. | Own | A key set with 50,000 keys, a key with 100,000 members, a `Retry-After` of 30 digits |
| CNF-114 | What no document asks for MUST NOT fail: a service may register a statement again that it knows, so another `Location` is a fault only if both receipts name one entry. The proof in a receipt is judged for the trees 1 and 2 only, because each kind of tree has its own form (RFC 9942 section 4.3). A 5xx for what is no statement is allowed, and a client over the limit may lose its connection. | 10103 2, 2.3.1, 4.3, 4.4.2.1; 9942 4.3 | A service that does each |

### 22.2 Checks

Those for a problem and for `Retry-After` look at every answer of the run.

| Check | Source | Level | Requirement |
|---|---|---|---|
| `transport` | 10103 4.4.1.2 | MUST | The connection is protected against eavesdropping, for example by TLS |
| `keys-status` | 10103 2.1 | MUST | GET /.well-known/scitt-keys answers with the keys |
| `keys-media-type` | 10103 2.1 | MUST | The keys are sent as application/cbor |
| `keys-set` | 10103 2.1 | MUST | The keys are a COSE Key Set (RFC 9052 section 7): an array of at least one key, each a map with its type, and with a byte string as kid if it has one |
| `keys-usable` | 10103 2.1 | stated | The keys can be used to verify receipts: they are whole, and for verifying |
| `keys-public` | 10103 2.1 | stated | The keys are public keys, without a private part |
| `keys-thumbprint` | 10103 2.2 | SHOULD | The kid of a key is its COSE Key Thumbprint (RFC 9679) |
| `keys-distinct` | 10103 2.2 | MUST | No URL names two keys: the kid of one is not the base64url form of the kid of another |
| `key-base64url` | 10103 2.2 | MUST | Each key is found by its kid in base64url without padding |
| `key-raw` | 10103 2.2 | MUST | A key whose kid is safe in a URL as it is, is found by that, too |
| `key-media-type` | 10103 2.2 | MUST | A single key is sent as application/cbor |
| `key-same` | 10103 2.2 | MUST | The answer is a single COSE Key, the one with this kid |
| `key-unknown` | 10103 2.2 | MUST | A kid that no key has is answered with 404 |
| `register-status` | 10103 2.3 | stated | A statement that is accepted is answered with 201 or 202 |
| `register-location` | 10103 2.3.1, 2.3.2 | MUST | That answer has a Location with the URL of the receipt |
| `register-media-type` | 10103 2.3.1 | stated | The receipt in a 201 is sent as application/cose, or as the type of RFC 9943 section 10.2 |
| `register-same-location` | 10103 2.3.1 | MUST | A service that answers with 201 and with 202 gives one registered statement the same Location in both |
| `resolve-status` | 10103 2.4 | stated | GET of the Location answers with 200, or with 204 while registration is in progress |
| `resolve-media-type` | 10103 2.4.1 | stated | The receipt in a 200 is sent as application/cose, or as the type of RFC 9943 section 10.2 |
| `resolve-no-store` | 10103 2.4.2 | SHOULD | A 204 has Cache-Control: no-store |
| `entry-unknown` | 10103 2.4.3 | MUST | An entry ID without a receipt is answered with a 4xx status |
| `receipt-tagged` | 9942 4.3 | MUST | A receipt is a COSE_Sign1 with its tag, 18 |
| `receipt-headers` | 9942 5.2.1 | MUST | The protected header of a receipt has the algorithm (1) and the kind of tree (395), both integers |
| `receipt-proof` | 9942 5.2.1 | MUST | The unprotected header of a receipt has at least one inclusion proof (396, -1), each a byte string, for the trees 1 (RFC 9162) and 2 (CCF) |
| `receipt-claims` | 9943 6 | MUST | The protected header of a receipt has CWT claims with an issuer and a subject |
| `receipt-kid` | 9943 6 | MUST | The protected header of a receipt has a kid, if it has no certificate, and the service has that key (RFC 10103 section 2.2) |
| `receipt-verifies` | 9943 5.1 | MUST | A receipt verifies for the statement (RFC 9942 section 5.2.1) with a key of the service |
| `refused-malformed` | 10103 2 | MUST | What is not a statement is answered with a 4xx or 5xx status |
| `refused-signature` | 9943 6.3 | MUST | A statement whose signature does not verify is not registered |
| `refused-algorithm` | 10103 2.3.3 | MUST | A statement with an algorithm that nobody has is refused |
| `refused-no-payload` | 10103 2.3.3 | MUST | A statement without its payload is refused, if the service did not get it another way |
| `refused-headers` | 9943 6.3 | MUST | A statement without the headers of RFC 9943 section 6 is not registered: CWT claims with a subject, and a kid or a certificate |
| `refused-4xx` | 10103 2.3.3 | SHOULD | A statement that is refused for a fault of the client gets a 4xx status, not a 5xx one |
| `problem-media-type` | 10103 2 | MUST | The body of every 4xx and 5xx is sent as application/concise-problem-details+cbor |
| `problem-object` | 10103 2 | MUST | That body is a Concise Problem Details object (RFC 9290): a map in CBOR |
| `problem-title` | 10103 2 | MUST | It has a title (-1), a text or a text with its language (tag 38) |
| `problem-detail` | 10103 2 | MUST | It has a detail (-2) of the same kind |
| `retry-after` | 9110 10.2.3 | stated | Retry-After, where it is sent, is a number of seconds or an HTTP date |
| `rate-limit` | 10103 5.3 | MUST | A client over the rate limit is answered with 429 |

### 22.3 What cannot be tested from outside

| Source | Level | Requirement, and why |
|---|---|---|
| 10103 2.1 | SHOULD | Keys that no longer sign stay available: only somebody who knows the older keys can tell |
| 10103 2.3 | MUST | The registration policy is applied before anything else is done: the order is not visible |
| 10103 2.3.3 | MUST | A statement without proof of possession is refused ("Confirmation Missing"): no document says where a statement has such a proof |
| 10103 4.3 | MUST | A service that does not authenticate clients limits their rate, or has another defence: a defence that did not act is not visible |
| 10103 4.4.2.3 | MUST | Nothing that is not signed, such as a request header, decides about a registration: a test can show that one header does not, never that none does |
| 10103 5.2 | SHOULD | The shortest time between two requests fits the service: a matter of its operation |

[10103]: https://www.rfc-editor.org/rfc/rfc10103.html

## Part 6: copies of a log

## 23. `follow`, `search`, `export`, `verify --from`, `restore`

Whoever has a copy of a log can check each decision of its operator, find an
entry that was made in an issuer's name, and give lost entries back. The five
commands read the same public data and check it in the same way. Nothing in a copy
is secret, and no command here needs a private key.

### 23.1 Where the data comes from

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-720 | `--from` MUST take the address of a service, a directory that `export` wrote, or one that `follow` keeps. From each the program MUST read only what is public: a checkpoint, the hash tiles, and the statements with their times (SRV-420, SRV-432). For a service or an export that is what is under `tlog/1/`. The checks MUST NOT depend on which of the three it is. | Own | The same log from each of the three; the same fault in each |
| SRV-721 | Of a service the newest checkpoint of all MUST be taken, `checkpoint/newest` (SRV-608), and `checkpoint` if there is no such address. The newest one shows most of what the log can be held to; its cosignatures MUST be kept as they came. Another note for the same size takes its place only if it has all signatures by keys that are known. | Own | A log with a slow witness; an older service |
| SRV-722 | A checkpoint MUST count only with a signature by the checkpoint key of type `h'06'`, which never changes (SRV-237). `--checkpoint-key FILE` gives it, in the form of `checkpoint-public-keys.txt`. Without it the key in entry 1 is taken, and the program MUST say, at each run until somebody gives the key, that the result then shows only that the log agrees with itself: whoever can answer in place of the log can show another log with other keys. Another key in entry 1 than the given one is an error. | SRV-222; Own | A whole second log with other keys, with and without the option |
| SRV-723 | Connections MUST be `https` and MUST have ML-KEM. The option `--allow-http-to-log` allows `http` with a loopback address in numbers, and MUST give a warning; `--allow-classical-tls-to-log` allows key exchanges without ML-KEM; SRV-429 has the option for certificates. Redirects MUST NOT be followed. The time for one answer and its length MUST be limited. An answer 429 or 503 MUST be asked for again after its `Retry-After`, a broken connection a limited number of times, and one file MUST NOT be waited for longer than ten minutes. | WIT-110; SRV-408 | A log that answers slowly, with too much, with 429, and with a redirect |
| SRV-724 | Memory MUST NOT grow with the log. Statements MUST be asked for in bundles of 256, several at once, and MUST be checked while the next ones are on their way. A bundle with more than 256 entries MUST be refused before more of it is decoded. | Own: a log can have 100 million entries and more | Peak memory with a log and with one ten times as long |

### 23.2 The checks

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-725 | Each entry MUST be checked as in SRV-220: its statement is in the registered form, the policy in force before it lets it in, its signature is good, its certificates are good at the time of the entry (SRV-211), its time is not before that of the entry before it, and service statements follow the rules of section 11. The time of the last entry MUST NOT be after that in the signature of the checkpoint. The identifiers MUST give the root of the checkpoint, and none is there twice (SRV-106). `verify --from` MUST find that too with limited memory; for a large log it needs 40 bytes of disk for each entry. The checkpoint MUST have the signatures that a start asks for (SRV-308). `verify --from` MUST print its time, the witnesses of the policy that signed it, and whether they are enough for the quorum. The first entry that fails MUST be named. | SRV-220 | One changed byte in each kind of data; an entry that is there twice; a certificate that has expired since, and one that had expired |
| SRV-726 | `verify --from` MUST also compare each hash tile that the log serves with the one that the entries give. `follow` and `restore` compute the tiles themselves and MUST NOT ask for them, except under SRV-731. | SRV-420 | One changed byte in a tile of each level |
| SRV-727 | The time of an entry is not in the tree. Nobody can prove a false one, unless it goes back or is after the checkpoint. The documentation MUST say so. | SRV-221 | Review |

### 23.3 `follow` and `search`

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-728 | `follow` MUST bring its copy to the newest checkpoint of the log and end. A timer runs it again. The copy keeps each checkpoint that it reached, the entries and the tiles. | Own | Two runs while the log grows |
| SRV-729 | New entries MUST be written in transactions of limited size. A run that was killed at any moment MUST go on after the last one that it had checked, and MUST NOT ask for older ones again. What is past the newest checkpoint of the copy is unfinished: no command MUST show, export or restore it. | Own | Kills at random moments; the requests of the next run |
| SRV-730 | Each run MUST compare the checkpoint that it gets with the newest of its copy. A smaller one that is part of the copy is an older state: exit status 3, and nothing is changed. The log may have lost entries, or something between it and the program keeps old answers; the text MUST say both. | SRV-222 | A log restored to an older state |
| SRV-731 | If the log signed a checkpoint that does not extend that of the copy, the program MUST say `FORK`, end with status 4, and keep both checkpoints in the copy for good; no later run MUST go on. It MUST be sure first: of two with one size the roots differ; of a smaller one the root differs from that of the copy at this size; for a larger one the same hashes from the tiles of the log give the root that it signed, and another one than that of the copy at the size of the copy. These hashes are kept with the checkpoints: the roots of the largest complete subtrees up to the size of the copy, and of those after it, from left to right. Any other difference is a wrong answer, with status 1: a server or a line can damage an answer without the log having signed anything. | LIB-531; SRV-222 | A fork before and after the size of the copy; a changed byte in a statement, and in tiles before and after the size of the copy; the run after a fork |
| SRV-732 | `--watch-issuer NAME` and `--watch-subject TEXT` MUST print one line of JSON for each new entry with this issuer or this subject: its number, identifier, time, issuer and subject, each escaped so that a line stays one line and has no control characters. A subject that ends in `*` stands for all with this beginning. Each option can be repeated, and an entry that fits one of them is printed. If there was such an entry the exit status is 5, unless there is a worse one. | Own: an issuer sees at once what was logged in its name | An entry of each kind; a subject with a line break and with `*` |
| SRV-733 | Only entries under a checkpoint that was reached MUST be printed. A run that was killed before it had written its lines MUST NOT lose them: the next one prints them again. An entry can be printed twice, but never not at all. | Own | Kills between the commit and the output |
| SRV-734 | `search` MUST look in a copy, without a network, for issuer, subject, beginning of a subject, a file or digest, and identifier, and MUST print lines as in SRV-732 in the order of the log. For the beginning of a subject alone the order is that of the subjects. It MUST use an index, not read the whole copy, and MUST NOT sort: the first line comes at once, however many there are. It MUST say on standard error which size the copy has and of what time its newest checkpoint is: what came later is not in the answer. | Own | Each filter; the plan of the query has no scan and no sort |
| SRV-741 | A copy that an older version made MUST be read by every command. The first `follow` MUST add what it does not have, in one transaction, and MUST say once that the older version cannot read the copy any more. Until then a search for a file or digest MUST say what to do. | Own | A copy of format 1: each command before, `follow` twice, and the search after |
| SRV-735 | `follow` MUST NOT send mail or messages, and MUST NOT serve its copy. Its lines and its exit status are what other programs need; an export of the copy can be served by any web server. | Own | Review |

### 23.4 `export`

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-736 | `export` MUST write, from a log or from a copy, the files that a service answers with, at the same paths: `tlog/1/checkpoint`, `tlog/1/tile/...` and `tlog/1/statements/{k}`. A web server for files that serves the directory is then a log that everybody can read and check. | [tlog-tiles][tiles]; Own | Each file is the same as the answer of the service; `verify --from` the directory and its address |
| SRV-737 | It MUST work while the service runs, for the checkpoint that the service has at `tlog/1/checkpoint` when the export starts (SRV-608), with the cosignatures that it has. If there is none yet, it MUST write nothing and say why. A copy does not say which of its checkpoints that is, so its export is for the newest of the copy. An export that is there and is longer than that checkpoint MUST stay as it is. If only the cosignatures are new, a second export MUST write them. | Own | Export under load; a cosignature that comes later; a log whose newest checkpoint has too few |
| SRV-738 | A second export to the same directory MUST write only what is new. A full tile and a full bundle never change; before it goes on, the checkpoint in the directory MUST be found to be a part of the log, else nothing is written. Each file MUST be written under another name and then renamed, and the checkpoint MUST be the last one, after all others are synced: an export that was cut off is still a good one of the older size. It MUST say in `export.progress`, beside `tlog`, up to which size the files are synced, at least every 65,536 entries, and the next run MUST go on there. Only one export at a time writes to a directory. | Own | A second export of a longer log; of another log; kills between two parts; two at once |

### 23.5 `restore`

| No. | Requirement | Source | Test |
|---|---|---|---|
| SRV-739 | `restore` MUST take the entries that the log lacks from `--from`, with all checks of section 23.2. The log MUST be a part of what is there: the root at its size is the same. The service must be stopped. | SRV-706 | Restore to a smaller size, then repair; a source of another log, and of a fork |
| SRV-740 | It MUST NOT sign anything. The new end of the log is the checkpoint of the log that was there, stored as it came. It MUST have all signatures that a start asks for (SRV-308), else it is not stored. Checkpoints between the old end and the new one are lost as signatures only (SRV-423). | SRV-310: a log signs one checkpoint for each size | The checkpoint, byte for byte; one without a signature of the log |
| SRV-741 | It MUST NOT let the log go on. That stays the task of the start: SRV-702 to SRV-704 hold for the restored log as for any other, so a log that is behind its anchor file or a witness still refuses to write. An anchor file that ends at an older state than the restored one MUST NOT confirm it, also if it ends at the checkpoint that was there before: that is not what a crash leaves. `restore` MUST NOT write to the anchor file, make one or put one aside, and MUST NOT ask for or make an `override`. | Own (D4) | An anchor file that knows more than the source; one from the same old backup |
| SRV-742 | It MUST compare the result with every state that it can know: the anchor file, and each `--checkpoint FILE`. If one of them is larger, the entries up to it are still missing: what was found MUST be kept, the exit status is 3, and the text MUST name both sizes. If one has another root, nothing MUST be written, and the status is 4. If there is no anchor file, it MUST say that nothing shows yet that this is the newest state, and that somebody can hold a newer one. | SRV-706; SRV-222 | A checkpoint of a larger size, and of a fork; no anchor file |
| SRV-743 | If the directory has the keys but no database, it MUST make the database from the source, with `--url`, and with `--anchor` for an anchor file at another place (SRV-709). The checkpoint key in the directory MUST be the one of the log. The database MUST be made under another name, in transactions of limited size, and MUST get its name when all of it is checked; a run that was killed MUST go on where it was. Entries that are added to a database that is there MUST be one transaction. If the write-ahead log of the lost database is still there, `restore` MUST refuse: it can have entries, and SQLite would add it to the new database. | Own | Kills at random moments; another key |

---

## Part 7: a list of files

## 24. Many files in one statement

A list has one line for each file. Its issuer signs one digest over all of them, and
the log gets one entry. Each file is checked alone, with a proof of its own, and each
line can be removed without a change of the others. The tree is that of
[RFC 9162][9162], the statement a hash envelope of [RFC 9995][9995]. Ours are the
form of a line, the head and the names in the proof. In the library it is the feature
`list`.

### 24.1 A line

```text
<random> <algorithm> <digest> <name>
```

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-901 | A list is a file of lines. Each has the four fields above with one space between them, and MUST end with one LF, the last one too. All hexadecimal digits are lower case. The bytes of a line without its LF are what is hashed: there is no other form to compute, and a reader MUST refuse every other one, with the number of the line. | Own | `reject_lists` |
| LIB-902 | `random` is 32 bytes in 64 digits, from the random source of the system, new for each line. It MUST NOT be made from a key, a seed, a counter or the file: whoever knows the rule could undo every removal. Nobody can check that from outside. 32 bytes of zero MUST be refused. | Own | `random-*`; review |
| LIB-903 | `algorithm` is `sha256`, and no other. `digest` is the SHA-256 of the bytes of the file, in 64 digits. | Own | `digest-*`, `algorithm-in-capitals`, `sha-512`, `md5` |
| LIB-904 | `name` is the rest of the line: UTF-8, 1 to 1,024 bytes, without U+0000 to U+001F, U+007F to U+009F, U+2028 and U+2029, and without a space at its start or end. Names are compared byte by byte and not normalised, so `é` in its two forms makes two names. | Own | The lists; the names in `reject_lists` |
| LIB-905 | A name is only text: no command opens a file by the name in a list, and every output for people MUST show control characters and marks of direction escaped. | Own | Own test in the client |
| LIB-906 | A list MUST NOT have a name or a random number twice, and has at most 1,048,576 lines. A proof cannot show whether that holds. An input without an end MUST be refused with memory that is bounded. | Own | `same-name`, `same-random-number`; own test |

### 24.2 Tree, head and statement

The leaf of a line is `H(0x00 || line)`, and the tree is that of section 4.2 in the
order of the lines. The **head** has three lines, each with its LF: `scitt-list/1`, the
number of lines in decimal without a leading zero, and the root in 64 digits.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-910 | The statement is a hash envelope with the SHA-256 of the head as its payload and `-16` as label 258. Label 259 MUST be `text/plain; scitt-list=1` in exactly these bytes, else the statement is not about a list and is refused as `header`. | 9995; Own | `lists`; `content-type-*`, `head-*` |
| LIB-911 | `iat` MUST be there: it is the time when the list was closed. | Own | `no-time` |
| LIB-912 | `sub` is the name of the series, a slash and the number of the list in it, from 1 to 2^63 - 1 in decimal without a sign or a leading zero. The number is what follows the last slash. The name of the series is not empty, the same for all its lists, and says nothing about persons: whoever reads the log sees it. | Own | `subject-*`, `slash-in-the-series` |
| LIB-913 | No program may sign a file of somebody else under this content type. Else he could hand in a head as a file, and get a list of his own signed. | Own | CLI-167 |

### 24.3 The proof for one line

One JSON object in UTF-8 with exactly these members, none twice, without a byte order
mark, and with nothing after it but at most one LF:

| Member | Value |
|---|---|
| `format` | `scitt-list-proof/1` |
| `line` | The line without its LF |
| `size`, `place` | The number of lines, and the place of this one from 0 on: whole numbers without fraction, exponent or leading zero |
| `path` | The hashes from the leaf to the root, each in 64 digits. `[]` for a list of one line, where RFC 9942 would want one hash at least |
| `statement` | The statement with its receipts in the header 394, in base64url without padding |

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-920 | A reader MUST refuse everything else. Before it computes a hash it MUST check that `size` is 1 to 1,048,576, that `place` is less, and that the path has the length for both. A proof of more than 1,048,576 bytes is `limit`. | Own | `reject_proofs`; own test |
| LIB-921 | To check a proof: compare the digest in the line with that of the file; compute the root from line, place, size and path; write the head; compare its SHA-256 with the payload; and check LIB-910 to LIB-912 and the signature. This needs no list, no other line and no network. | 9162 2.1.3.2; Own | `accept`, `reject_with_statement`; each bit of a proof changed |
| LIB-922 | A checked proof says that the issuer signed a list with this file. Only a receipt says that a log has it, and the result MUST NOT say so without one. The proof tells its reader the number of lines and the place of this one, and nothing about another line. | Own | Type of the result; review |

### 24.4 Removal

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-930 | A line is removed by writing `removed`, a space and its leaf in 64 digits in its place. The root, the head and the proofs of all other lines stay as they were. This is the same before and after the list is signed. | Own | `removed_from_7` |
| LIB-931 | Several names in one command are removed together or not at all, and a name that is not there is an error. | Own | Own test |
| LIB-932 | The documentation MUST say that a `removed` line proves no removal: nobody signs it, and a list can have one from the start. It MUST say that the leaf can be personal data until every copy of the random number is gone: in the list, in backups and in proofs that were given out. | Own | Review |

### 24.5 A series

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-940 | Whoever has several statements of one issuer and one series can see which numbers are missing between the smallest and the largest. A list that is missing before or after them cannot be seen so, and the documentation MUST say it. | Own | Own test: a gap of one and of several |
| LIB-941 | Two lists with one number and different heads are a fault of the issuer, and both MUST be told. The same list twice is none, also in two entries. | Own | Own test |

[sc]: https://github.com/action-state-group/scitt-cose/tree/9131dcfa2f730938478a2604248dd1fe17c59d75/test-vectors
[ccf]: https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-08
[tiles]: https://github.com/C2SP/C2SP/blob/tlog-tiles/v1.0.0/tlog-tiles.md
[witness]: https://github.com/C2SP/C2SP/blob/tlog-witness/v1.1.0/tlog-witness.md
[note]: https://github.com/C2SP/C2SP/blob/signed-note/v1.1.0/signed-note.md
[cp]: https://github.com/C2SP/C2SP/blob/tlog-checkpoint/v1.1.0/tlog-checkpoint.md
[cosig]: https://github.com/C2SP/C2SP/blob/tlog-cosignature/v1.1.0/tlog-cosignature.md
[pol]: https://c2sp.org/tlog-policy
[tp]: https://c2sp.org/tlog-proof
[9162]: https://www.rfc-editor.org/rfc/rfc9162.html
[9995]: https://www.rfc-editor.org/rfc/rfc9995.html
