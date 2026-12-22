# Specification of scitt and scitt-server

State: draft of 22 December 2026. It says exactly what the library `scitt`
and the program `scitt-server` do. The reasons are in [design.md](design.md),
the choices in [decisions.md](decisions.md).

**Part 1, the library, comes first because it is built first.** Its sections
2 to 5 are complete. The sections marked *to be written* follow.

## 1. Conventions

- MUST, MUST NOT, SHOULD and MAY have the meaning of
  [BCP 14](https://www.rfc-editor.org/info/bcp14) when in capitals.
- Each requirement has a number that is never used again for another one:
  `LIB-` for the library, `SRV-` for the server.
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
| 9360 | [RFC 9360](https://www.rfc-editor.org/rfc/rfc9360.html), certificates in COSE |
| 9597 | [RFC 9597](https://www.rfc-editor.org/rfc/rfc9597.html), CWT claims in headers |
| 9679 | [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html), key thumbprint |
| 9864 | [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html), algorithm numbers |
| 9942 | [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html), COSE receipts, with its [errata](https://www.rfc-editor.org/errata_search.php?rfc=9942) |
| 9943 | [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html), SCITT architecture |
| 9995 | [RFC 9995](https://www.rfc-editor.org/rfc/rfc9995.html), hash envelope |
| SCRAPI | [draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11) |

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
| `key` | No trusted key fits, or the key is not of the algorithm's type |
| `proof` | A proof is malformed or cannot belong to its stated tree |
| `signature` | The signature does not verify over the bytes rebuilt |
| `issuer` | The receipt names another log than the caller expects |
| `limit` | A size limit is exceeded |

---

# Part 1: the library

## 2. CBOR

The library reads one strict form of CBOR for statements, receipts, proofs
and keys. RFC 8949 allows more.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-101 | Input MUST be exactly one data item with nothing after it. | Own | `trailing-byte`, `truncated` |
| LIB-102 | Every integer, length and tag number MUST be in its shortest form. | 8949 4.2.1; as a condition: Own | `long-payload-head`, `proof-long-integer` |
| LIB-103 | Indefinite lengths MUST be refused. | 8949 4.2.1; as a condition: Own | `indefinite-outer` |
| LIB-104 | Allowed types: integers from -2^63 to 2^63-1, byte strings, text strings in valid UTF-8, arrays, maps, `true`, `false`, `null`. Floats, `undefined`, other simple values, and tags MUST be refused, also under labels the library does not read. The one tag allowed is 18, around the whole COSE_Sign1. | Own | `float`, `inner-tag`, `wrong-tag`, `iat-float` |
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
| LIB-210 | ECDSA signatures MUST be `r || s`, each in the length of the curve: 64 bytes for P-256. A DER signature MUST be refused. | 9053 2.1 | `es256-kid`; own test |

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
| LIB-223 | `alg` MUST be in the protected header and be an integer. | 9943 6.1 | `no-alg` |
| LIB-224 | `crit`, if present, MUST be a protected, non-empty array of labels. Each MUST be present in the protected header and MUST be one of 1, 3, 4, 15, 16, 33, 34, 258, 259, 260. | 9052 3.1 | `crit-unknown`, `crit-absent` |
| LIB-225 | LIB-204 (presence), LIB-205 and LIB-206 MUST be checked. | 9943 6 | `no-claims`, `no-iss`, `no-sub`, `no-key-hint`, `x5chain-iss-not-uri` |
| LIB-226 | 258, 259 and 260 MUST NOT be in the unprotected header. With 258 present, 3 MUST NOT be in either. 259 or 260 without 258 MUST be refused. | 9995 4 | `unprotected-258`, `hash-envelope-content-type`, `preimage-type-alone` |
| LIB-227 | `x5chain` MUST be a byte string or an array of at least two. If the protected header has `x5t` with SHA-256 and there is an `x5chain`, the hash MUST be that of its first certificate. | 9360 2 | `es256-x5chain-2`, `x5chain-array-of-1`, `x5t-mismatch` |
| LIB-228 | A statement with payload `null` MUST be readable. Checking its signature needs the payload from the caller; without it the result is `header`. A payload given for a statement that has one MUST be refused. | 9052 4.1 | Own test |
| LIB-229 | Labels and claims the library does not know MUST be kept and shown to the caller, not refused. | 9052 3 | `extra-label`, `extra-claim` |
| LIB-230 | The signature MUST be checked over the protected bytes as received. | 9052 4.4 | `map-order`, `bad-signature`, `changed-payload` |
| LIB-231 | Certificates MUST be returned as bytes. The library does not build or check a path, and MUST say so in the documentation of the function. | Own (D14) | Review |

| LIB-232 | The two levels MUST be separate functions, and the result type MUST show which was used. | Own | scitt-cose `v1` vectors at the COSE level |

### 3.4 The hash-only profile

One function checks a statement against the default registration policy, so
that a client can check before it sends and the server uses the same code.

| No. | Requirement | Reason word | Test |
|---|---|---|---|
| LIB-240 | 258 MUST be present. | `content-payload` | `embedded-payload` |
| LIB-241 | The hash algorithm MUST be -16, -43 or -44. | `hash-algorithm` | Own test |
| LIB-242 | The payload MUST be present and have exactly the length of that hash. | `payload-missing`, `digest-length` | `digest-length` |
| LIB-243 | Protected labels MUST be among 1, 4, 15, 16, 33, 34, 258, 259. | `header-not-allowed` | `extra-label`, `payload-location` |
| LIB-244 | Claims MUST be among 1, 2, 6. | `claim-not-allowed` | `extra-claim` |
| LIB-245 | The unprotected header MUST be empty or hold 394 only. | `unprotected-not-allowed` | Own test |
| LIB-246 | `iss` at most 512 characters; `sub` at most 256; neither with a control character (U+0000 to U+001F, U+007F to U+009F). | `claim-length`, `claim-character` | Own test |
| LIB-247 | Text values of 16 and 259 at most 127 characters; `kid` at most 64 bytes; at most 4 certificates; the statement at most 32,768 bytes in the form of LIB-301. | `header-length`, `certificates`, `statement-length` | Own test |

Source of all: Own (D3). The limits are values the caller can change; the
defaults are these.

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
| LIB-304 | The documentation MUST say that an ECDSA statement has a second valid signature, `(r, n - s)`, that anybody can compute and that gives another entry. The library MUST NOT treat the two as one. | Own (D2) | Own test |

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
| LIB-412 | 1 and 395 MUST be in the protected header, both integers. | 9942 5.2.1 | `no-alg`, `no-vds` |
| LIB-413 | 395 MUST be 1. Any other value is `unsupported`, except as in section 5.4. | 9942 5.1 | `unknown-vds` |
| LIB-414 | `crit` as in LIB-224, but the labels understood are 1, 15 and 395. | 9052 3.1 | `crit-unknown` |
| LIB-415 | 396 MUST be in the unprotected header: a map whose only key is -1, with an array of 1 to 16 byte strings. | 9942 5.2.1; 16: Own | `no-proofs`, `proof-not-wrapped`, `extra-proof-type` |
| LIB-416 | Each proof MUST decode, on its own under section 2, to an array of size, index and an array of hashes, and MUST pass LIB-313, also after one that verifies. | 9942 5.2 | `second-proof-bad`, `size-zero`, `path-not-array` |
| LIB-417 | An empty path MUST be accepted for size 1 and index 0. | 9162 2.1.3.1, erratum 9386 | `single-entry` |
| LIB-418 | For each proof the root MUST be computed from the entry. The receipt is valid when the signature verifies over at least one of these roots. The result names that proof. If none verifies, the result is `signature`. | 9942 5.2.1 | `two-proofs`, `last-of-7`, `two-entries`, `changed-path`, `wrong-index`, `wrong-key`, `statement-bytes-entry` |
| LIB-419 | `kid`, if present, MUST be a byte string. With a key set, only keys with that `kid` are tried, all of them; without a `kid`, or without a match, the result is `key`. A caller MAY instead give one single key, which is used whatever the `kid`. | 9052 3.1 | `kid-text`; own test |
| LIB-420 | The algorithm fixes the key: -7 and -9 need a P-256 key; -19 and -8 an Ed25519 key. Anything else is `key`. If the COSE_Key states an algorithm it MUST be that of the receipt. | 9053 2.1, 9864 | `esp256`, `eddsa-polymorphic`, `alg-of-other-key`, `unknown-alg` |
| LIB-421 | If the caller gave the log's name, `iss` in the receipt MUST be present and equal, byte for byte. If not, the result is `issuer`. | 9943 5.1, 7.1 | Own test |
| LIB-422 | CWT claims, if present, MUST be a map; in it `iss` and `sub`, if present, MUST be text and `iat` an integer not below 0. A wrong type is `claims`. If the map, `iss`, `sub` or `iat` is absent, the check MUST NOT fail for that reason; the result says which are absent. 9943 6 requires `iss` and `sub`, 9942 does not, and receipts without them are in use. | 9943 6; Own | `no-claims`, `iat-only`, `iss-not-text` |
| LIB-423 | Unknown unprotected labels MUST be ignored. Nothing read from the unprotected header may be reported as signed. | 9052 3 | `unknown-unprotected` |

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

Optional, behind a build feature: tree type 2 of
[draft-ietf-scitt-receipts-ccf-profile-08][ccf]. The number is requested from
IANA and not assigned, so the feature stays marked experimental.

| No. | Requirement | Source | Test |
|---|---|---|---|
| LIB-440 | Before a hash is computed, each proof MUST be checked: a map with exactly the keys 1 and 2; the leaf an array of 32 bytes, text of 1 to 1024 bytes, 32 bytes; the path an array of pairs of a boolean and 32 bytes. Without the length checks a proof can be forged. | CCF profile 3.2 | Own test: a path hash of 64 bytes |
| LIB-441 | The third part of the leaf MUST equal `entry` of LIB-302, computed from the caller's statement. | CCF profile 2.2 | scitt-cose `valid-ccf-vds2` |
| LIB-442 | All proofs MUST give the same root. A consistency proof (-2) in the receipt is `unsupported`. | CCF profile 5; -2: Own | Own test |
| LIB-443 | -35 with a P-384 key MUST be supported here. | 9053 2.1 | scitt-cose `valid-ccf-vds2` |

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

| Refused here only | Because of |
|---|---|
| `float16`, `float64-shortest`, `nan16-payload`, `nan16-keys-twice`, `undefined`, `simple-32`, `keys-simple-and-float` | LIB-104 |
| `go-only-array-key`, `go-only-map-key`, `go-only-null-and-undefined-keys` | LIB-105 |
| `nested-16`, `nested-31`, `outer-unprotected-nested-30` | LIB-107 |
| `array-131072-*`, `map-131072-*` (four) | Size limit of 65,536 bytes for a statement read (section 8) |
| `outer-unsorted-unprotected` | LIB-222: label 99 is in both headers |

---

*To be written: 6 checkpoints and cosignatures; 7 the client; 8 limits,
interface and vectors. Part 2: the server.*

[sc]: https://github.com/action-state-group/scitt-cose/tree/9131dcfa2f730938478a2604248dd1fe17c59d75/test-vectors
[ccf]: https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-08
[tiles]: https://c2sp.org/tlog-tiles@v1.0.0
[witness]: https://c2sp.org/tlog-witness@v1.1.0
