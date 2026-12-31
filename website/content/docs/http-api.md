+++
title = "HTTP interface"
description = "Every address of a service, what it answers, and each error with its first word."
weight = 53

[extra]
group = "reference"
+++

Use this page to talk to a service without `scitt-client`: from `curl`, from another language, or through a
gateway. [Register from your own program](@/docs/your-program.md) shows how to make a statement. The bodies are in COSE and CBOR, which are binary formats. **`curl` checks nothing**: to know that a
receipt is good, use [`scitt-client verify`](@/docs/client.md#scitt-client-verify) or the
[library](@/docs/library.md).

For programs there is a description in OpenAPI 3.1:
[openapi.json](https://github.com/NormB/scitt-server/blob/main/contract/openapi.json).

The examples go on from [your first statement](@/docs/first-statement.md): the service runs at
`https://localhost:8443`. `curl` needs [OpenSSL 3.5 or later](@/docs/errors.md#handshake-failure).

## The five that you need most

**Is it there?** The answer is a text with all addresses:

```sh
curl -sS --cacert tls/ca.pem https://localhost:8443/ | grep '^POST'
```

```text
POST /entries                       register a signed statement
```

**Register** a statement. The answer is the receipt, and `Location` names the entry:

```sh
curl -sS --cacert tls/ca.pem -H 'Content-Type: application/cose' \
  --data-binary @release.statement -D headers.txt -o again-2.receipt \
  -w '%{http_code}\n' https://localhost:8443/entries
grep -i '^location' headers.txt
```

```text
201
<name>: https://localhost:8443/entries/<entry>
```

**Get a receipt** for a statement that is in the log. The name of the entry is the SHA-256 of the statement:

```sh
entry=$(sha256sum release.statement | cut -d ' ' -f 1)
curl -sS --cacert tls/ca.pem -o fresh.receipt -w '%{http_code}\n' \
  "https://localhost:8443/entries/$entry"
```

```text
200
```

That name is right for a file that you got from `scitt-client sign`. If a file has
[receipts in it](@/docs/receipts.md), take `entry` from `scitt-client inspect`.

**Get the statement** of an entry, and look into it:

```sh
entry=$(sha256sum release.statement | cut -d ' ' -f 1)
curl -sS --cacert tls/ca.pem -o fetched.statement \
  "https://localhost:8443/entries/$entry/statement"
scitt-client inspect fetched.statement | jq -r .subject
```

```text
urn:example:release:2.1
```

**See how far the log is.** The second line is the number of entries:

```sh
curl -sS --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint | head -n 2
```

```text
localhost:8443/tlog/1
<number>
```

## All addresses

The first four are those of
[RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html), the SCITT Reference APIs.
The others are read-only additions, for those who check the whole log.

| Request | Answer |
|---|---|
| `POST /entries` | Registers a statement: 201 with the receipt, and its address in `Location`. 202 without one if receipts [wait for witnesses](@/docs/witnesses.md#let-receipts-wait) |
| `GET /entries/{id}` | A new receipt for an entry. With `?alg=-7`, for example, under the active key with this COSE algorithm, or 404. 204 with `Retry-After` while the receipt waits |
| `GET /.well-known/scitt-keys` | The keys that verify the receipts, a COSE Key Set |
| `GET /.well-known/scitt-keys/{kid}` | One of them, by its thumbprint in base64url |
| `GET /entries/{id}/statement` | The statement as it is registered |
| `GET /entries/{id}/tlog-proof` | A [proof](@/docs/proofs.md) that the statement is in the log that the witnesses signed. 204 with `Retry-After` until they have |
| `GET /policy`, `GET /tlog/1/policy` | The signed [policy](@/docs/policy.md) in force, as COSE |
| `GET /keys`, `GET /tlog/1/keys` | The signed [statement about the keys](@/docs/change-keys.md) in force, as COSE. Only this says which keys were withdrawn |
| `GET /tlog/1/checkpoint` | The newest signed [checkpoint](@/docs/checkpoints.md). With witnesses in the policy, the newest that enough of them signed |
| `GET /tlog/1/checkpoint/newest` | The newest of all |
| `GET /tlog/1/checkpoint/{size}` | The one of a size |
| `GET /tlog/1/tile/...` | The tree as [tiles](https://c2sp.org/tlog-tiles) |
| `GET /tlog/1/statements/{n}` | 256 statements with their times |
| `GET /` | A short text about the service |

- `{id}` is the entry: the SHA-256 of the statement, 64 lowercase hexadecimal
  digits.
- A statement has the media type `application/cose` or
  `application/scitt-statement+cose`, and a receipt `application/cose`.
- A 2xx answer is sent only after the entry is on the disk.
- The same statement again gives the same entry and a new receipt.
- No request needs a token. The signature of the statement decides.

To test a service, this one or another, against the RFC of the interface, there is the
program [scitt-conformance](https://github.com/NormB/scitt-server/blob/main/crates/scitt-conformance/README.md).

**Each independent log needs a host name of its own.** Clients fetch the set of keys at the
root of the host, `/.well-known/scitt-keys`, so two logs behind one name would answer for
each other.

The policy says how to check a receipt: `entry_rule` is how an entry is made from a
statement, and `receipt_profile` names the tree.

A [witness](@/docs/witness.md) has two addresses of its own, those of
[tlog-witness](https://c2sp.org/tlog-witness@v1.1.0).

## Errors

Every 4xx and 5xx has a body of [RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html): CBOR with a title and
a detail. You can read it without a program for CBOR, because both are plain text:

```sh
curl -sS --cacert tls/ca.pem -o problem.cbor -w '%{http_code} %{content_type}\n' \
  https://localhost:8443/entries/1
tr -c '[:print:]' ' ' < problem.cbor
```

```text
400 application/concise-problem-details+cbor
<cbor>Invalid locator<cbor>locator: an entry is named by 64 lowercase hexadecimal digits
```

The detail starts with a word and a colon. **Act on the status and that word**,
which is also the `reason` in the [metrics](@/docs/monitoring.md); the sentence
after it can change. No error repeats a part of the request.

| Word | Status | Title | Cause, and what to do |
|---|---|---|---|
| `length` | 413 | Statement Too Large | Over 65,536 bytes. Sign the hash of the content, not the content |
| `media-type` | 415 | Unsupported Media Type | Send `Content-Type: application/cose` |
| `encoding`, `header`, `critical`, `claims` | 400 | Malformed request | It is not a signed statement in the strict form |
| `algorithm` | 400 | Bad Signature Algorithm | The policy does not allow the algorithm of the statement |
| `payload-missing` | 400 | Payload Missing | The digest must be in the statement |
| `content-payload` | 400 | Rejected | Only the hash of content is registered |
| `issuer` | 400 | Rejected | The policy has no such issuer. The operator can [admit it](@/docs/policy.md) |
| `subject` | 400 | Rejected | This issuer may not use the subject |
| `key` | 400 | Rejected | The issuer has no key with this `kid`, or it is not one for the algorithm |
| `signature` | 400 | Rejected | The signature does not verify |
| `chain` | 400 | Rejected | The [certificates](@/docs/issuer-certificates.md) do not lead to one that the policy names, or one of them is not for this |
| `certificate-time` | 400 | Rejected | A certificate is not valid now |
| `certificate-name` | 400 | Rejected | The certificate does not have the name of the issuer |
| `query` | 400 | Malformed request | `alg` is one number in decimal |
| `locator` | 400 | Invalid locator | An entry is named by 64 lowercase hexadecimal digits |
| `entry`, `checkpoint`, `tile`, `statements`, `path` | 404 | Not Found | There is no such thing |
| `algorithm` | 404 | Not Found | The service has no active key with the algorithm of `alg` |
| `key` | 404 | No such key | There is no key with this identifier |
| `method` | 405 | Method Not Allowed | `Allow` names the right one |
| `time` | 408 | Request Timeout | The statement did not arrive within 10 seconds |
| `rate` | 429 | Too Many Requests | This address or this issuer is over its [limit](@/docs/limits.md). Try again after `Retry-After` |
| `damaged` | 500 | Internal Server Error | Only for `tlog-proof`: the checkpoint for this proof cannot be read. Tell the operator |
| `storage` | 500 | Internal Server Error | The log failed, and the statement may or may not be in it. The service stops |
| `queue` | 503 | Service Unavailable | Too many requests wait, or too many long answers are not sent yet. Try again after `Retry-After` |
| `read-only` | 503 | Service Unavailable | The disk is almost full, the [clock](@/docs/monitoring.md#the-clock) is far ahead of the log, or the [anchor file](@/docs/backup.md) does not confirm the log |

Other rules of the hash-only form are 400 `Rejected` too: `hash-algorithm`,
`digest-length`, `header-not-allowed`, `header-length`, `claim-not-allowed`,
`claim-length`, `claim-character`, `unprotected-not-allowed`, `certificates` and
`statement-length`. The [specification](@/docs/spec.md) has them.

A 429 and a 503 mean that the statement was not registered. After a 500 nobody knows: ask
for `GET /entries/{id}` once the service runs again.

## Next

- [When something goes wrong](@/docs/errors.md): the messages of the programs.
- [Limits](@/docs/limits.md): how often you can ask.
- [Specification](@/docs/spec.md): the exact rules.
