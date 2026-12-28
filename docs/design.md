# Design of scitt-server

State: 23 December 2026, with 0.2.0. This document gives the reasons. The exact
rules are in [spec.md](spec.md); where the two differ, the
specification holds. The names D1, D2 and so on are the decisions in
[decisions.md](decisions.md).

How to read the claims: a linked claim was read at that source, in the
revision given in [Sources](#sources), on 22 December 2026. **Measured** means
measured for this document. **Estimate** and **not checked** mean what they
say.

## 1. Summary

scitt-server records signed statements in a log that can only grow and
answers each with a receipt that can be checked offline. The proposal:

| Topic | Proposal |
|---|---|
| Interface | All of SCRAPI 11, plus read-only resources for auditors |
| What is logged | Signed statements over a **hash** only ([RFC 9995][rfc9995]); everything else is refused by default |
| Log | RFC 9162 SHA-256 tree in SQLite, one writer for each log and readers beside it, served as [C2SP tiles][tiles] |
| Receipts | COSE receipts ([RFC 9942][rfc9942]) |
| Post-quantum | Required by default: ML-KEM for traffic, ML-DSA for signatures (D19) |
| Against a lying operator | Signed checkpoints, cosigned by independent witnesses over the [C2SP witness protocol][witness] |
| Policy | Itself a signed statement in the log, as [RFC 9943][rfc9943] section 5.1.1.1 requires |
| Shape | One program, and a library `scitt` that sipnab and vcon-server share |
| Size | Many clients, issuers, logs and entries: [what was measured](capacity.md), and [how it grows](#growing-further) |

**It is not the first.** These exist and were read (section 13 weighs them):

| Project | What it is | Why it is not already the answer |
|---|---|---|
| [scitt-ccf-ledger][ccf] (MIT) | Microsoft's service on the Confidential Consortium Framework | Aims at AMD SEV-SNP hardware, x86-64 only, set up by votes of its members; implements SCRAPI revision 09 |
| [capsule-anchor][anchor] (Apache-2.0) | Python service with a public instance | Recommends PostgreSQL in production; its SCRAPI `POST /entries` takes only one kind of log checkpoint, other statements use its own routes |
| [scittles][scittles] (MIT) | Python and SQLite, from the vCon community | Follows an older SCRAPI (303 answers); its tree entry for an embedded payload is the hash of that payload only, so the issuer's signature is not in the tree |
| [transparency-service][tradeverifyd] (Apache-2.0) | Go, describes itself as experimental | Last commit read: 15 November 2025 |
| [Rekor v2][rekor] (Apache-2.0) | Sigstore's log, on [Tessera][tessera] tiles | Own API and entry type; not SCITT |

What none of them offers together: current SCRAPI for any issuer, a strict
no-content rule, a policy kept in the log, C2SP witnesses, and a defined
answer to a restored backup, in one program. That combination is the reason
to build.

## 2. Users, use cases, non-goals

| User | Wants to prove | Statement |
|---|---|---|
| sipnab | A call container was created, and sent to a store | One per event, hash of an event record |
| vcon-server | Its audit log at n records had this root | One per server checkpoint, hash of the checkpoint |
| Software publisher | This file is release 2.1 | Hash of the file or of its SBOM |
| Relying party | The above, offline, years later | Holds statement, receipt, cosigned checkpoint |
| Auditor | The operator followed its own policy | Reads the whole log |

[draft-howe-vcon-lifecycle-02][lifecycle] section 5 names ten vCon events
(`vcon_created`, `vcon_sent`, `vcon_consent_revoked` and others). It defines
no statement format, so sipnab and vcon-server must agree on one; that is
their work, not the service's.

**Non-goals:** storing content; judging whether a statement is true; search
by person or subject; issuing certificates; several writers for one log (many logs in
one service are a goal, D23); trusted hardware; payment or accounts.

The program is also a witness for the logs of other operators
([specification](spec.md), section 21), so that two operators can witness each
other. It judges only that a log grows, not what is in it.

### How "no content, no personal data" is enforced

The policy checks these before anything is written:

| Rule | Default | Effect |
|---|---|---|
| Hash envelope only | Header 258 (`payload-hash-alg`) required: SHA-256, SHA-384 or SHA-512; header 3 refused, as RFC 9995 section 4 says | The payload is a digest |
| Payload length | Exactly the output length of that hash | No text in the payload |
| Detached payload | Refused: "Payload Missing" | The service never needs content |
| Protected headers | Only 1, 4, 15, 16, 33, 34, 258, 259. Any other label is refused, 260 (`payload-location`) too unless the operator allows it | No free-text label |
| CWT claims | Only `iss`, `sub`, `iat` | Same |
| Unprotected headers | Refused if not empty. One exception: receipts (394) are dropped, so a statement already logged elsewhere can be registered | Nothing unsigned is taken in |
| Lengths | `iss` 512, `sub` 256 characters; statement 48 KiB; 4 certificates | Little room to hide data |
| `sub` pattern | Set per issuer, for example `urn:uuid:` | No names or phone numbers by accident |

RFC 9943 section 6.3 lets a service accept unprotected headers but requires
them to be emptied before logging. Refusing them is stricter and allowed.

**What this cannot stop.** The service checks form, not meaning. 32 bytes of
"digest" can be 32 bytes of text. A certificate can name a person. A `sub`
can be a pseudonym for a conversation. A hash of something guessable, such as
a phone number, can be found by trying all numbers. So the operator's rules
must also say: hash a record that contains a random salt of at least 128
bits, and use a `sub` that means nothing without data kept elsewhere.

### Erasure law

This is engineering input, not legal advice. The European Data Protection
Board's [Guidelines 02/2025][edpb] (version 2.0, 7 July 2026) concern
blockchains, but the problem is the same:

- A salted or keyed hash is still personal data. Once the salt or key is
  deleted, the hash should not be linkable to the original (paragraph 52).
- Unsalted hashes are in general not enough (paragraph 52).
- Erasure must be considered at design time (paragraphs 102 to 104).

The design's answer has three levels:

1. Personal data stays with the issuer. The issuer erases record and salt.
2. The tree holds only a digest of each statement (section 5), so the
   operator can remove the **body** of one statement, for example one with a
   person's name in its certificate. All proofs of all entries still verify.
3. The digest stays for ever. It covers the issuer's signature, so it cannot
   be guessed from the content alone.

Removal has a price: that entry can no longer be re-checked by an auditor,
which RFC 9943 section 5.1.1.2 requires. It is therefore off unless the
policy announces it, needs an operator command, and is itself logged. Copies
that auditors or mirrors took are out of reach. D7 asks for a decision.

## 3. SCRAPI

Base: [draft-ietf-scitt-scrapi-11][scrapi], 26 June 2026. It is approved and
in the RFC Editor's queue; the [datatracker][scrapi-dt] showed "Awaiting
Publisher" on 21 December 2026. So its content is close to fixed. It was not
always so: revision 10
answered a running registration with 303 and 302, revision 11 with 202 and
204.

| Resource | Answers | Notes |
|---|---|---|
| `GET /.well-known/scitt-keys` | 200, COSE Key Set | Current and all retired receipt keys |
| `GET /.well-known/scitt-keys/{kid}` | 200, 404 | `kid` is the [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html) thumbprint; accepted in base64url |
| `POST /entries` | 201 with receipt; 202; 4xx; 5xx | `Location` is always `/entries/{id}` |
| `GET /entries/{id}` | 200, 204 with `Retry-After`, 404 | A **fresh** receipt each time |

**Entry identifier.** The hex SHA-256 of the statement as logged. A client can
compute it before sending, so an answer lost on the network is recovered with
one `GET`. Posting the same bytes again gives the same `Location` and a fresh
receipt, never a second entry.

**Asynchronous registration.** Every 2xx is sent only after the entry is on
disk. The normal answer is 201. The service answers 202 when the operator
requires witness cosignatures before a receipt and they have not arrived
within the wait limit (2 seconds by default).

**Errors** are RFC 9290 problem details with the draft's own titles where one
fits:

| Condition | Status | Title |
|---|---|---|
| Not strict CBOR, or not a tagged COSE_Sign1 | 400 | Malformed request |
| Algorithm not in the policy | 400 | Bad Signature Algorithm |
| No payload | 400 | Payload Missing |
| Bad signature, chain, issuer, header or length | 400 | Rejected (`detail` starts with a fixed reason word) |
| Body too large; wrong media type | 413; 415 | Own titles |
| Too many requests | 429 with `Retry-After` | Too Many Requests |
| Queue full, or log in read-only state | 503 with `Retry-After` | Own title |

**What SCRAPI 11 leaves open.** It marks nothing as likely to change. It does
not define:

- Client authentication (section 4.3) and what a policy contains (section 1.1).
- How a detached payload reaches the service (section 2.3).
- Reading a statement back, consistency proofs, checkpoints, or any interface
  for auditors.
- The form of an EntryID, a size limit, or how a key is marked as compromised.
- Finer error causes: [issue 215][scrapi-215] is open.
- Its examples show the receipt's `kid` as text and the inclusion path as one
  byte string; RFC 9942 has a byte string and an array. The examples are not
  normative; we follow RFC 9942.

**Additions outside SCRAPI**, all read-only:

| Resource | Purpose |
|---|---|
| `GET /entries/{id}/statement` | The statement; the same path as scitt-ccf-ledger |
| `GET /entries/{id}/tlog-proof` | Inclusion proof and cosigned checkpoint in one file, [C2SP tlog-proof][proof] |
| `GET /tlog/1/checkpoint`, `/tlog/1/tile/...` | The log as [C2SP tiles][tiles]; `1` is the number of the log |
| `GET /tlog/1/statements/{n}` | 256 statement bodies at a time, for auditors; a removed body is a marked gap |

## 4. Registration policy

**Who may write.** The statement's own signature decides. A row in the policy
names one issuer (`iss`), how its key is found, and its limits:

| Trust anchor | Stage | Reason |
|---|---|---|
| `x5chain` in the protected header, validated to a listed root or issuing certificate | First | RFC 9943 section 6 makes `x5t` or `x5chain` support mandatory; sipnab sends it |
| `kid` naming a public key listed in the policy | First | Smallest setup: no certificates |
| OpenID Connect | Out | RFC 9943 allows it, but keys fetched online cannot be re-checked by an auditor years later |

RFC 9943 does not say how a certificate proves the right to use an `iss`. We
define it: the row lists `iss` and root together, and by default the leaf
certificate must carry that `iss` as a URI name. The policy has each certificate
once, and rows that share it name it by its SHA-256. The certificates are signed with
ML-DSA (FIPS 204) unless the row allows a classical algorithm, and they are for
code signing, for a purpose that the row names, or for none in particular (D21).
Revocation lists are not
consulted, because an auditor could not repeat the answer; an issuer is
removed by a new policy.

Access tokens are not planned. SCRAPI section 4.4.2.3 forbids unsigned signals
as input to the decision what is logged, so a token could only serve rate
limits, and those by address and issuer need none.

**The policy is in the log.** RFC 9943 section 5.1.1.1: policy and trust
anchors must be registered as signed statements, and the most recent one in
the log applies.

- The policy is a JSON document: issuers, roots, keys, limits, allowed
  algorithms and headers, the log's name, the witness rule, whether bodies
  may be removed, and the entry of the previous policy.
- It is signed with an **operator key that is not kept on the server**.
- The service's own statements (policy, keys, removal, override, successor)
  are the only ones whose payload is content and not a hash.
- Entry 0 is the first policy. This is the second bootstrap method of section
  5.1.2, and the kind section 9.4.3 prefers.
- Entry 1 is a statement of the service's keys. Both are written together,
  because RFC 9942 as published cannot encode a receipt for a log with one
  entry ([erratum 9386][errata], reported, not verified).
- A new policy applies from the entry after it. An auditor replays the log
  and applies to each entry the policy before it.
- Registration time is stored and given as `iat` in the receipt. It is the
  service's own claim; witness timestamps bound it from above.

## 5. The log

### What one entry is

Neither RFC 9942 nor RFC 9943 says exactly which bytes an `RFC9162_SHA256`
tree hashes for a statement, and services differ. This is the hardest thing
to change later (D2):

| Who | Tree entry |
|---|---|
| Plain reading of RFC 9942 section 5.2.1 | The statement bytes |
| [scitt-cose vectors][cose-vectors]; capsule-anchor `POST /entries` | SHA-256 of the whole statement |
| capsule-anchor, other statements | SHA-256 of the signed bytes, without the signature |
| [CCF profile][ccf-profile] (another tree type) | SHA-256 of the tagged statement with empty unprotected header, inside a larger leaf |

Proposal, the second row made exact, and the same digest as the CCF profile:

```text
R     = tagged COSE_Sign1 with an empty unprotected header
entry = SHA-256(R)                 (32 bytes, also the entry identifier)
leaf  = SHA-256(0x00 || entry)     (RFC 9162 section 2.1.1)
```

A body can then be removed without breaking a proof, and the 65,535-byte limit
of an entry in the tile format does not matter. The framing around the signed
bytes has one accepted encoding. The protected header is kept as signed. The working group is
[discussing statement identifiers][ident] now; the rule belongs in that
discussion.

### Storage

| Option | For | Against |
|---|---|---|
| **One SQLite file** | Statement, identifier index, tiles and checkpoint in one transaction; crash safety is SQLite's; one file to back up | C code in the build; tiles are served by the program |
| Tile files, as Tessera's [POSIX storage][tessera-posix] | Any web server or CDN can serve them | Duplicate detection needs a second store; crash safety across files is ours to get right |
| Own append-only file | The least to store | Everything is ours to get right |

Proposal: SQLite, and later files for what is finished ([growing further](#growing-further)).
vcon-server already runs its audit log this way.

**Reading.** Each request reads on a connection of its own, beside the writer, and sees
only what is published. Its proof has to lead to the published root before a receipt is
signed.

**Writing.** Signatures and policy are checked in parallel. One thread at a time then
takes what has arrived, and:

1. In one transaction: gives consecutive numbers, stores bodies, identifiers
   and tiles, and stores one signed checkpoint for the batch.
2. Commits with a full sync to disk.
3. Appends the checkpoint to an **anchor file** on another disk, and syncs it.
4. Publishes the checkpoint. Every waiting client gets its answer; proofs and
   signatures for them are made in parallel, while the next batch is written.

A crash before step 2 loses nothing that was acknowledged; a crash after it
is completed at the next start. Every receipt's tree size is the size of a
published checkpoint. A lock stops a second writer. The policy promises no
order beyond "order of logging" (RFC 9943 section 9.1).

**Starting.** A start compares the newest checkpoint with the stored tiles, and the
newest 65,536 entries with their tiles, and then serves. The rest is compared while the
service runs, which takes half of one processor. The service stops if something is
wrong, and does not start again before everything is right. No answer rests on the part
that waits: a body is hashed again when it is read, a proof must lead to the published
root, and new entries are added to hashes that gave the signed root.

**What a start believes.** The checkpoint signs the tree, and nothing else in the
database. So each commit also writes a record of the service to itself, with a MAC
(HMAC-SHA256). Its key comes from the private key for checkpoints, by HKDF with the name
of the log. Only the service can check it, and only the service has to. A start
demands the record of exactly the newest checkpoint. Without it, every entry is compared
before the first answer.

| What a start reads | What says that it is right | If not |
|---|---|---|
| The newest checkpoint | Its signature | The start stops |
| Tiles, where the tree goes on | The root in the checkpoint | The start stops |
| The list of the service's own statements, and their bodies: they are the policy and the keys | The record: their numbers and hashes | Every entry is compared, and shows what is wrong |
| The address of the service, the path of the anchor file, the time of the newest entry | The record | The start stops |
| `restored`: up to where `restore` brought entries | The record. Without one, an anchor file that is one commit behind confirms nothing | The start stops |
| `cosigned`, `quorum`: where the last signatures of witnesses are | The signatures under the checkpoint that a row names; the record says if a row is missing | A line in capital letters. A wrong row is ignored, and written again |
| The newest checkpoint with a quorum that the service saw, if receipts wait for witnesses | The record, and the signatures. No signature alone counts for witnesses that the policy no longer names | Entries that only they covered wait for the next quorum |
| How far the check of older entries is, and the number of classical signatures | The record | Every entry is compared |
| Whether the log is confirmed | Not in the database: the anchor file and the witnesses say it at each start | Read-only |
| Limits for clients | Not in the database: options of `serve`, and memory | |

What the record does not find:

- **An older copy** of the whole database, with its own record and checkpoint. The anchor
  file finds that. Without an anchor file the log is read-only, and if the operator then
  goes on with an override, nothing shows what was lost.
- **Another time of an old entry.** Times are not in the tree; only that of the newest
  entry is in the record.
- **Somebody who has the private keys** of the service, and so can sign everything.

If the private key for checkpoints is in a device one day, there is no record. Then each
start compares every entry, and says why it takes long. And if receipts wait for
witnesses, a change of witnesses lets older entries wait too, until the new ones have
signed once.

**The check that goes on** writes down how far it is after each 65,536 entries. The next
start goes on there, and compares the next part before it answers. So damage that
stopped the service stops the next start too, even if `damage.txt` could not be written.
After a week or three starts without an end the service says so. A disk that cannot be
read is no damage: the check tries again after a minute.

**Speed.** [Capacity](capacity.md) has the numbers, what limits each, and the commands.

### Growth

**Measured** with generated statements: 253 bytes with `kid`, 627 with one
P-256 certificate, 1,033 with two. Tree, digests and index take about 0.12 GB
per million entries (index 46 MB, two sets of 32-byte hashes 64 MB, and
overhead).

These are classical signatures. With `kid` and ML-DSA-65, the default (D19), a
statement has 3,464 bytes, with ML-DSA-87 4,815. Each certificate with ML-DSA-65
adds about 5.5 KB (measured on the test vectors).

| Per million entries | ML-DSA-65, `kid` | ML-DSA-87, `kid` | ES256, `kid` | ES256, 1 certificate | ES256, 2 certificates |
|---|---|---|---|---|---|
| Disk | 3.8 GB | 5.2 GB | 0.4 GB | 0.8 GB | 1.2 GB |

| Load | Entries in 10 years | Disk with ML-DSA-65 | Disk with ES256 |
|---|---|---|---|
| 10,000 a day | 37 million | 140 GB | 14 to 44 GB |
| 100,000 a day | 365 million | 1.4 TB | 140 to 440 GB |
| 1 million a day | 3.7 billion | 14 TB | 1.4 to 4.4 TB |

With little traffic nearly every entry gets a checkpoint of its own. That adds
about 3.4 KB for each, signed with ML-DSA-44 (measured on the test vectors), until old checkpoints may be deleted.

Storing each certificate chain once would remove most of the difference
between the columns. An ES256 receipt is about 0.9 KB at a million entries and
1.2 KB at a billion.

### Growing further

The service has to support large numbers of clients, issuers, logs and entries (D23).
[Capacity](capacity.md) shows how far one log in one process goes today. This is the way
from there. Nothing in this part is built.

**What stands in the way**

| Limit | Why it is there | What lifts it |
|---|---|---|
| About 1,500 issuers with ML-DSA-65 keys | The policy is one statement of at most 4 MiB, and each change repeats all of it | The statement `issuers`: only the rows that are added and removed |
| One log for each process | `serve` takes one directory | Many logs in one service |
| A backup copies the whole log each time | All of it is in one file that changes | Finished parts as files that never change |
| All reads go through the process | Tiles and statements are rows of a database | The same files, behind any web server, object store or CDN |
| One thread writes a log | The entries have one order | More logs. For one log it is not the first limit: signatures are |

**One way is recommended.** Each log keeps one writer and one SQLite database. The
database has the index of identifiers, the checkpoints, the tiles that are not full and
the newest entries. Everything before that is moved into files that never change: full
tiles in the C2SP layout, and packs of statements with their times. The files are on a
disk, or in an object store. One service holds many logs.

How an entry moves, so that nothing acknowledged is lost:

1. The files for a finished part are written, synced, read again, and compared with the
   tiles of the database.
2. One transaction notes the part as moved, with the hash of each file.
3. A later transaction deletes its rows. A crash between two steps leaves the entries
   twice, never nowhere.
4. A read asks the database first and then the files. A body from a file is hashed again,
   and its proof has to lead to the published root, as now.

**What it costs**

- Two places to read from, to verify and to restore from. A lost file is a gap that
  `verify` has to name.
- The form of the packs is one more format that has to be readable for ever. So it should
  be the answer of `/tlog/1/statements/{n}`, which is public already.
- An older program refuses a log that has moved entries. A log of 0.1.0 opens as it is,
  and changes only when its operator turns this on.
- The index stays in the database: about 46 bytes for each entry, 4.6 GB for 100
  million. It is what finds a statement that is registered twice.

**What was not chosen.** PostgreSQL adds a service to run and a network between a log and
its storage, and the order of a log still needs one writer. Several front processes for
one writer would help only a log that needs more than one machine can sign. Both can
come later, behind the same reads and the same one writer.

**Packages.** Each can be built by itself against these borders: all reads go through
`Readers` (`reader.rs`), all writes through `Writer` (`batch.rs`) and `Store`.

| Package | What it does | Touches | Needs | Done when |
|---|---|---|---|---|
| 1. `issuers` | A service statement with rows added and removed; an index of issuers in the database; `policy next --add-issuers FILE`; how a log says who is admitted now | `policy.rs`, `files.rs`, a new table | Nothing. **First** | 100,000 issuers: a lookup as fast as with 10, a start under a second, a change that writes only its rows. A log without such a statement stays as 0.1.0 made it |
| 2. Many logs | `serve` with a directory of logs. The host name of a request chooses the log, because the key set of SCRAPI is at the root of a host; a path prefix is the second way. Each log has its own keys, policy, origin, anchor and writer. Connections, threads and memory are shared, and no log can take all of them | `main.rs`, `http.rs`, `metrics.rs`, a new `logs.rs` | Nothing | 1,000 logs in one process; damage in one stops only that one; memory for each idle log stated |
| 3. Packs | Moves finished parts into files, as above; `Readers`, `verify`, the check at a start and the kill test know both places | `store.rs`, `reader.rs`, `scan.rs`, `verify.rs`, a new `packs.rs` | Nothing; not beside work on `store.rs` | The kill test passes with moves under way; the database of a log with 100 million entries has the index and the newest entries only |
| 4. Object store | The same files in a store with the interface of S3, and a web server or CDN in front. Full tiles already say that they never change | `packs.rs`, options | 3 | Tiles and statements are read without the process; a store that is away stops moves, not registration |
| 5. Backup of what is new | `backup` copies the database and only the files that the copy does not have; `restore` puts them together and verifies | `store.rs`, `main.rs` | 3 | A second backup of a log with 100 million entries takes as long as its database, not its files |
| 6. A reading copy | A process that follows a log and serves tiles, statements and checkpoints. It has no keys, so receipts come from the service | A new command | `follow` | It never shows what the log has not published |
| 7. The numbers again | The load program for many logs, 100,000 issuers and files, on a machine with nothing else on it | `tests/capacity.rs`, [capacity.md](capacity.md) | 1 to 3, as they land | The tables have before and after |

1, 2 and 3 can start at once. If time is short, 1 and 2 come first: they lift the
limits that a user meets, while 3 to 6 make a log cheaper to keep.

### Year 10

Hashes can never be deleted: old proofs need them. The tile format does allow
[pruning][tiles], but only under a retention policy announced beforehand, and
it advises refusing requests rather than deleting. What an operator does:

1. **Start a successor log** when the file is unhandy, the keys are old, or
   the hash function is in doubt. The policy sets a target, for example every
   two years. Rekor v2 plans about every [six months][rekor].
2. The old log gets a last entry naming the successor; the successor's entry 2
   names the old log's final size and root, cosigned by the witnesses.
3. The old log stays readable, by the same program or as static files.
   Receipts keep verifying with nothing but the old public key.
4. An operator who stops hands the static files to others. A client that kept
   its statement, receipt and cosigned checkpoint needs no server at all.

## 6. Receipts and keys

| Algorithm | COSE number | Use |
|---|---|---|
| ES256 | -7 | Used in the examples of RFC 9942 and SCRAPI |
| ML-DSA-65 | -49 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)) | For receipts that have to hold for decades |
| ES384, ML-DSA-87 | -35, -50 | For users who must have the higher strength |
| Ed25519 | -19 | Choice at setup |
| ESP256, ESP384 | -9, -51 | Verified |

- [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) marks ES256 (-7) and
  EdDSA (-8) "Deprecated" in favour of -9 and -19. We never issue -8. We issue
  -7 for now because verifiers know it (D5).
- ML-DSA-65 makes a receipt about 4 KB instead of 0.9 (measured with a
  signature of its size). Few verifiers know it yet, so a service can have
  both kinds of key (D17). D18 says how a client asks for the second
  receipt.
- Statement algorithms are a policy list. RSA is for statements only: PS256, and
  RS256, which sipnab uses with an RSA key. RS256 is "not recommended" in the
  IANA registry, so a policy has to allow it by name (D17).

**A receipt does not prove its position.** Tree size and index are outside the
signature ([erratum 9316][errata], reported). Our receipts always match a
published checkpoint of the same size, so the checkpoint supplies the signed
size. The library reports size and index as unproven unless it has one.

**Four keys, one job each** (RFC 9943 section 9.4 asks for this):

| Key | Where | If stolen, the thief can | The thief cannot |
|---|---|---|---|
| Receipt key | Server | Sign receipts for statements that were never logged | Get a witness to cosign the invented tree |
| Checkpoint key | Server | Sign a second version of the log | Get honest witnesses to cosign both |
| Operator key | Offline | Admit any issuer, name new keys | Do it unseen: it is in the log |
| TLS key | Server | Pose as the web site | Forge receipts |

A thief who controls the server has the first, second and fourth together.

**Rotation.** The operator logs a new keys statement, then the new receipt key
signs. Old public keys are served for ever. Old receipts stay valid, and
`GET /entries/{id}` gives one under the new key. The checkpoint key is
different: the witness network's rules say a listed log's configuration
[is never updated][wn-participate], so that key lives as long as its log and
changes with the successor.

**After theft of the receipt key.** Receipts under it prove nothing alone any
more. Those with a cosigned checkpoint from before the theft still do. The
operator logs the withdrawal, publishes the time, and clients fetch fresh
receipts. SCRAPI has no field for "withdrawn", so a client that is offline
cannot learn of it.

## 7. Equivocation: showing different logs to different people

A receipt alone does not prevent this: an operator can keep two logs, and
receipts from both verify. The defence is that others see the log too.

| Part | Proposal |
|---|---|
| Checkpoint | [C2SP tlog-checkpoint][checkpoint] v1.1.0, Ed25519 |
| Witness | [C2SP tlog-witness][witness] v1.1.0: it cosigns only if the new log extends the one it saw. Reused, not reinvented |
| Cosignatures | [Ed25519 and ML-DSA-44][cosignature]; the C2SP documents prefer the second for new use |
| Witness rule | [C2SP tlog-policy][tlogpolicy] file in the registration policy, for example 3 of 4 |
| Monitor | `scitt-server follow`: copies another log, checks every step, applies its policy, reports a fork, and what is logged in the name of an issuer. `search` looks in that copy |
| Gossip | No protocol. A client can hand its checkpoint to any follower to compare |

The [witness network][wn] offers shared configuration, but calls itself
experimental and has **no production list yet**; seven operators are listed
for staging. Admission is by a mail to its maintainers, who want to hear from
people. Until there is a production list, the operator arranges two or three
witnesses directly.

**How large a quorum?** With k of n cosignatures required, two versions of the
log need 2k - n dishonest witnesses. With 2 of 3 that is **one**; with 3 of 4
it is two; with half or fewer it is none at all. Start with 2 of 3 and say so;
aim for 3 of 4.

Cosignatures arrive after the first receipt. Once a checkpoint with a quorum
covers an entry, `GET /entries/{id}` answers with a receipt at that size.
A witness never delays an entry, and what it says stops the log only with a
signature of the log itself under it. If the policy says `receipt_after_quorum`,
there is no receipt before that checkpoint. Nothing has to remember who waits:
an entry waits while the newest checkpoint with a quorum does not cover it.

| Client holds, offline | It can detect | It cannot detect |
|---|---|---|
| Statement and receipt | Changed statement, wrong service key, wrong proof | A second log; a stolen receipt key; an entry it never heard of |
| Plus checkpoint of that size | The above, and a false size or index | A second log |
| Plus witness cosignatures | The above, and a second log, unless 2k - n witnesses are dishonest | What was logged later; that a newer statement replaces this one |
| Two checkpoints and a consistency proof | That one extends the other | Which is "the" log, without witnesses |

No client can detect offline that a statement was refused or that an answer is
old. That needs a query to the log, a witness or a follower.

## 8. Threat model

| Attacker | Can do | Defence | What remains |
|---|---|---|---|
| Outsider on the network | Read, change, replay traffic | TLS; statements and receipts are signed; the same bytes give the same entry | Traffic analysis |
| Outsider, flooding | Costly signature checks; memory for answers | Size check, rate limit of the address and issuer lookup before the signature check; bounded queue; a share of the memory for each address; 429 and 503 | A large flood needs help from the network provider |
| Listed issuer, dishonest | Log false statements, or content dressed as a digest | Signed under its name, for ever; limits; removal by policy | False statements stay. A receipt never says "true" |
| Thief of an issuer's key | Log in its name | New policy without that key | Entries before that; the issuer must say which |
| Thief of the receipt key | Forge receipts | Cosigned checkpoints | Clients that check the receipt only |
| Operator, dishonest | Fork, rewrite, drop, backdate | Witnesses; followers; policy in the log | Refusing or delaying service. Backdating within the time between two cosignatures |
| Operator, careless | Restore an old backup | Section 9 | A fork no outside party has seen yet |
| Dishonest witnesses | Cosign a fork | Several independent ones | With 2 of 3 required, one dishonest witness is enough |
| Sender of malformed input | Exploit parsers | No `unsafe` in our code, strict CBOR, depth and size limits, fuzzing | Bugs in dependencies |
| Sender of two encodings of one statement | Confuse identity | One accepted framing | An ECDSA signature has a second valid form; it becomes a second, harmless entry |
| Supplier of a dependency | Malicious release | Lock file, `cargo-deny`, few dependencies, reproducible build as a goal | A subtle change |
| Quantum computer, later | Forge ES256 and Ed25519 | ML-DSA statements, receipts and cosignatures | What was signed with classic algorithms only |

## 9. Operation

One program: `init`, `serve`, `policy`, `backup`, `restore`, `verify`,
`follow`, `search`, `export`, `witness`. One TOML file for what is local:

```toml
[server]
listen = "[::]:443"                                # [tls] left out here
url = "https://log.example.org"
data = "/var/lib/scitt-server/log.sqlite"
anchor = "/mnt/other-disk/checkpoints"
[keys]
receipt = "/etc/scitt-server/receipt.pem"
checkpoint = "/etc/scitt-server/checkpoint.pem"
```

What affects registration is not in this file but in the signed policy.

- **TLS** by rustls with certificate reload. Plain HTTP only with an option that
  names it, on a loopback address behind a proxy ([D22](decisions.md)).
- **Limits** per issuer and per address; 429 with `Retry-After`, as SCRAPI
  section 5.3 requires.
- **Metrics** on a separate address: entries, refusals by reason, queue,
  commit time, age of the last cosignature for each witness, disk space, state
  (writing, read-only). Never an `iss` or `sub`.
- **Upgrade**: the file holds a schema version. A newer program upgrades it
  before it first writes, in one transaction; an older one refuses it. The entry rule never changes within
  a log.

### Backup and restore without a fork

A log restored to size 900 that had reached 1,000 will give numbers 900 to 999
to other statements. Both versions carry valid signatures: a fork, made in
good faith.

| Step | Rule |
|---|---|
| Every start is read-only first | Writing starts only after the checks below |
| Check 1: anchor file | Newer than the database: refuse to write |
| Check 2: witnesses | Each is asked for its latest checkpoint. Larger than ours, or different: refuse, now and at every later start. One that does not answer within 10 seconds is reported and asked again. A witness refuses the older size itself, with 409 and the size it knows |
| Check 3: nobody answers | Stay read-only. An operator command can override; the override is logged as a statement |
| Repair | `restore` fetches the missing entries from a follower or an export, checks each, and ends at a checkpoint that the log signed. It signs nothing, and checks 1 to 3 decide afterwards as at every start: a copy can be older than what somebody else holds |
| Entries are lost for good | **The log is closed.** A successor log with a new name and new keys starts, and says so. Holders of lost receipts can register again |

What remains: if the newest entries were seen by no anchor, witness or
follower, the program cannot know. The same holds for a copy of a log that was
taken together with its anchor file and started elsewhere. Clients holding those receipts can show it.
So the advice is a follower at a second site, copying continuously; a nightly
backup is the second line. vcon-server's audit log has the same anchor check
and a formal model of it in its repository, which can be the starting point.

## 10. Crates

| Crate | Contents | Not in it |
|---|---|---|
| `scitt` | Build and check statements; hash envelope; verify receipts (RFC 9162, and the CCF tree for interoperability); tree proofs; checkpoints, cosignatures; the SCRAPI client | Async runtime, sockets, files, policy |
| `scitt-server` | HTTP, policy, storage, witnesses, operations | - |
| `scitt-conformance` | Tests a service of anybody from outside; not published yet | Anything a user of a service needs |

The client performs no input or output: it says which request to send next and
is given the answer. So sipnab keeps its blocking HTTP code, and vcon-server
its asynchronous client.

| Dependency | Version read | Licence | Minimum Rust | State |
|---|---|---|---|---|
| [ciborium](https://crates.io/crates/ciborium) | 0.2.2, **January 2024** | Apache-2.0 | 1.58 | Very widely used; no release in almost three years; recent commits are upkeep |
| [aws-lc-rs](https://crates.io/crates/aws-lc-rs) | 1.20.0, December 2026 | ISC and (Apache-2.0 or ISC) | 1.71 | AWS; active; C code; already in both projects |
| [rustls-webpki](https://crates.io/crates/rustls-webpki) | 0.103.17, November 2026 | ISC | 1.71 | Active; validates certificate chains (D21) |
| [axum](https://crates.io/crates/axum) | 0.8.9, April 2026 | MIT | 1.80 | Active; already in both projects |
| [rusqlite](https://crates.io/crates/rusqlite) | 0.44.0, December 2026 | MIT | 1.89 | Active; bundles SQLite, C code |

- `ciborium` and the cryptographic library stay out of our public interface, so
  both can be replaced (D10, D17).
- Tile crates exist ([tlog_tiles](https://crates.io/crates/tlog_tiles),
  [rfc9162-tiles](https://crates.io/crates/rfc9162-tiles)) and
  [scitt-cose-receipt](https://crates.io/crates/scitt-cose-receipt) are young
  or rarely released. The tree code is a few hundred lines; we write it and
  test against theirs.
- Minimum Rust: 1.85 for `scitt`, for wide use; 1.99 for the server, as in
  sipnab and vcon-server.
- `unsafe_code = "forbid"` in both crates.

**What leaves sipnab** (`src/app/vcon_scitt.rs`, read at commit `e057e7f`):
the CBOR writer, statement framing, the problem-details reader, and the
polling rules. Its events, key loading, HTTP code and record files stay.
sipnab gains what it lacks: today it stores a receipt without checking it.

**sipnab's present statement would be refused** by the default policy. Its
payload is JSON with the store's URL and the vCon's identifier, and it sets
header 3. It must become a hash envelope over that JSON plus a salt, with the
JSON kept beside the container (D8).

**vcon-server** is a client only, planned for June 2027 in its
[roadmap](https://vcon-server.com/docs/roadmap/). Its server checkpoint
already covers every tenant's log with one root. Registering the hash of each
server checkpoint covers every record with one statement per interval. A
statement per vCon is needed only where an outside party wants proof about a
single one (D9). Its own tree code can stay as it is.

## 11. Interoperability

| Test | Against | When |
|---|---|---|
| Tree and proofs | RFC 9162 algorithms; the published CT test vectors | Every change |
| Receipts and statements, good and bad | [scitt-cose vectors][cose-vectors] (Apache-2.0), fetched at a fixed commit, not copied | Every change |
| Statement identity | The 62 cases of [draft-gruszka-scitt-statement-identification-07][ident] | Every change |
| Our receipts, checked by others | scitt-cose in Python, Go and Rust | Every change |
| Our client against another service | scitt-ccf-ledger in a container, "virtual" mode, x86-64 | Nightly |
| Witness protocol | [transparency-dev/witness](https://github.com/transparency-dev/witness) | Nightly |
| SCRAPI conformance | `scitt-conformance`, a black-box test program that takes any URL, one check per requirement of the RFC ([specification](spec.md), section 22) | Every change; weekly against scitt-ccf-ledger; offered to other projects |

Expected differences with scitt-ccf-ledger, from its [source][ccf-ops]: it
follows SCRAPI 09, so a running registration gives 303 and then 302, or an
older 202 form without its `api-version` parameter; its receipts use the CCF
tree. The profile asks IANA for number 2, which is
[not assigned yet][ccf-profile]. The test therefore covers the client and
receipt verification, not equal behaviour. We publish our own vectors under
both licences of this repository.

## 12. Stages

Basis of the estimates: vcon-server's audit log (tree, checkpoints, verifier)
is 2,836 lines of code and 7,498 of tests, committed between 25 November and
19 December 2026 beside other work, or about 800 lines of tested code a week.
sipnab's SCITT client is 1,226 lines with its unit tests, plus 1,477 of tests.
The weeks are **estimates in calendar time at that pace**, and stop being true
if other work takes the time.

| Stage | Entry | Exit | Size | Weeks |
|---|---|---|---|---|
| **1. Library** `scitt` | D1, D2, D3, D10, D17 decided | All vectors pass; sipnab uses it and checks its receipts; verifies receipts of two other services | 2,000 to 3,000 lines | 3 to 5 |
| **2. Server** | Stage 1; SCRAPI RFC published or its text re-read; D4 to D7 and D11 to D13 decided | Conformance tests pass; killed at random points 10,000 times without losing an acknowledged entry; restored old backup refused through the anchor file; sipnab registers with it in CI | 3,500 to 5,500 lines | 5 to 8 |
| **3. Trustworthy** | Stage 2 in the owner's use for a month | Cosigned by 2 witnesses run by others; follower, rotation, successor and restore each rehearsed; outside review done, its findings fixed or published | 2,000 to 3,000 lines | 3 to 5, plus the review |
| **4. First independent operator** | Stage 3 | Somebody else runs it for 3 months, upgrades once, restores once in rehearsal; 1.0 | Mostly guides | 1 to 2, plus the 3 months |

Useful alone: stage 1 gives sipnab and vcon-server receipt checking against
**any** service. Stage 2 serves tests and private use; its page must say that
its operator has to be trusted. The time and price of the outside review are
**not known**.

**If time is short, cut in this order:** `follow` (use a tile export
and `verify`); built-in TLS (use a proxy); `kid` issuers; CCF receipt
verification. If still short, stop after stage 1 and use an existing service.
**Do not cut:** the hash-only rule, policy in the log, the restore check,
witnesses in the log's own service
(stage 3).

## 13. Risks

| Risk | Assessment | Answer |
|---|---|---|
| The standard changes | Low for SCRAPI, which waits for publication. Real for the entry rule and statement identifiers | One module for each; raise the entry rule with the working group first |
| Nobody hosts one | The main risk. Others already run public services: capsule-anchor's answered with 83,026 entries, and [one more][markovian] offers tiles, witnesses and receipts | The library is useful with any of them. Look for a second operator early |
| One maintainer, who also has sipnab and vcon-server | High | Stage 1 replaces code instead of adding a product; each stage is useful alone |
| The first users share one owner | An owner's own log proves little to others | Independent witnesses; aim for stage 4 |
| An abandoned log | Hurts everyone who relied on it | No public instance before stage 3; the policy states how long it will run; static export |
| Name | See below | State clearly what it is not |

**Name and trademark.** Searched on 22 December 2026 for "scitt-server":

- crates.io, PyPI, npm: no package of that name, nor one named `scitt`.
- GitHub: no other repository of that name. Web search: no product of that
  name.
- "SCITT" is the name of the [IETF working group][wg] and of the community
  site [scitt.io](https://scitt.io/). The name could be taken for an official
  or reference implementation. README and web site should say: independent, not
  an IETF product.
- A web search showed no registered mark "SCITT". The trademark registers
  themselves were **not searched**.

## 14. The web site

[scitt-server.com](https://scitt-server.com/) has a front page, guides and
reference pages, and pages made from this directory: design, decisions and
specification. What the front page says:

- What a transparency service is, in a few sentences.
- The state of each crate, and what a user has to trust the operator for.
- What it will not do: store content, or tell whether a statement is true.
- Where to read more, and which other services exist today.
- That it is an independent project and not a product of the IETF.

It does not say "secure", "compliant", "tamper-proof" or "GDPR-ready", and it
promises no date. `scripts/website.py` checks the front page for such words.

## 15. The five decisions taken first

Decided on 22 December 2026:

1. **Build** (D1): the library first, then the server.
2. **One entry** (D2) is the SHA-256 of the statement. It can never change in
   a running log.
3. **Hashes only** (D3) is the default.
4. **SQLite, C2SP tiles and witnesses** (D4). D23 now says how the storage grows.
5. **The first service** (D6) is run by the project's owner, privately. No public
   instance before stage 3 is done.

## Sources

| Source | Revision and date |
|---|---|
| RFCs | [9943][rfc9943] architecture, June 2026; [9942][rfc9942] receipts, June 2026, with [three errata reported][errata] and none verified; [9995][rfc9995] hash envelope, July 2026; [9162][rfc9162] Merkle tree, December 2021 |
| [SCRAPI][scrapi] | -11, 26 June 2026; compared with -09 and -10 |
| [CCF profile][ccf-profile] | -08, 17 December 2026 |
| [vCon lifecycle][lifecycle] | -02, 1 November 2026, individual draft |
| [Statement identification][ident] | -07, December 2026, individual draft |
| C2SP | [tiles][tiles] v1.0.0; [checkpoint][checkpoint], [witness][witness], [cosignature][cosignature], [signed note][note] v1.1.0; [proof][proof] and [policy][tlogpolicy] have no released version; repository at `0364964`, 4 December 2026 |
| Services read | scitt-ccf-ledger `5eb9008` (20 December 2026, release 0.22.0); capsule-anchor `55fbf9d` and scitt-cose `9131dcf` (21 December 2026); scittles `6653ab2` (18 April 2026); transparency-service `813bb4f` (15 November 2025); Rekor v2 `90d3da2` (18 December 2026); Tessera `6233b32` (16 December 2026) |
| Own projects | sipnab `e057e7f`, vcon-server `8866b286` (22 December 2026) |

No code was copied from any of them.

[rfc9943]: https://www.rfc-editor.org/rfc/rfc9943.html
[rfc9942]: https://www.rfc-editor.org/rfc/rfc9942.html
[rfc9995]: https://www.rfc-editor.org/rfc/rfc9995.html
[rfc9162]: https://www.rfc-editor.org/rfc/rfc9162.html
[errata]: https://www.rfc-editor.org/errata_search.php?rfc=9942
[scrapi]: https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11
[scrapi-dt]: https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/history/
[scrapi-215]: https://github.com/ietf-wg-scitt/draft-ietf-scitt-scrapi/issues/215
[ccf-profile]: https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-08
[lifecycle]: https://datatracker.ietf.org/doc/html/draft-howe-vcon-lifecycle-02
[ident]: https://datatracker.ietf.org/doc/html/draft-gruszka-scitt-statement-identification-07
[edpb]: https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf
[tiles]: https://github.com/C2SP/C2SP/blob/tlog-tiles/v1.0.0/tlog-tiles.md
[checkpoint]: https://github.com/C2SP/C2SP/blob/tlog-checkpoint/v1.1.0/tlog-checkpoint.md
[witness]: https://github.com/C2SP/C2SP/blob/tlog-witness/v1.1.0/tlog-witness.md
[cosignature]: https://github.com/C2SP/C2SP/blob/tlog-cosignature/v1.1.0/tlog-cosignature.md
[note]: https://github.com/C2SP/C2SP/blob/signed-note/v1.1.0/signed-note.md
[proof]: https://c2sp.org/tlog-proof
[tlogpolicy]: https://c2sp.org/tlog-policy
[wn]: https://witness-network.org/
[wn-participate]: https://witness-network.org/participate
[ccf]: https://github.com/microsoft/scitt-ccf-ledger/tree/5eb9008d7e1e73cd16bfcbea6dcd682d245e0431
[ccf-ops]: https://github.com/microsoft/scitt-ccf-ledger/blob/5eb9008d7e1e73cd16bfcbea6dcd682d245e0431/app/src/operations_endpoints.h
[anchor]: https://github.com/action-state-group/capsule-anchor/tree/55fbf9dcf3af373073afb0efd414f673604e5559
[cose-vectors]: https://github.com/action-state-group/scitt-cose/tree/9131dcfa2f730938478a2604248dd1fe17c59d75/test-vectors
[scittles]: https://github.com/vcon-dev/scittles/tree/6653ab2da4ef5cebf5a02688be124c5759087b30
[tradeverifyd]: https://github.com/tradeverifyd/transparency-service/tree/813bb4f42fe0d50ba6cffbf0c5ad606075fc18e2
[rekor]: https://github.com/sigstore/rekor-tiles/tree/90d3da2dc9bded42558c01b52f7209716e70f052
[tessera]: https://github.com/transparency-dev/tessera/tree/6233b32447b0db49c34fcbb378d38eb5d2a8d06b
[tessera-posix]: https://github.com/transparency-dev/tessera/blob/6233b32447b0db49c34fcbb378d38eb5d2a8d06b/storage/posix/README.md
[markovian]: https://log.markovianprotocol.com/
[wg]: https://datatracker.ietf.org/wg/scitt/about/
