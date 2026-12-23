+++
title = "HTTP interface"
description = "Every address of a service, what it answers, and each error with its first word."
weight = 43

[extra]
group = "reference"
+++

The first four addresses are those of
[draft-ietf-scitt-scrapi-11](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11).
The others are read-only additions, for those who check the whole log.

| Request | Answer |
|---|---|
| `POST /entries` | Registers a statement: 201 with the receipt, and its address in `Location` |
| `GET /entries/{id}` | A new receipt for an entry. With `?alg=-49`, only if it has this COSE algorithm |
| `GET /.well-known/scitt-keys` | The keys that verify the receipts, a COSE Key Set |
| `GET /.well-known/scitt-keys/{kid}` | One of them, by its thumbprint in base64url |
| `GET /entries/{id}/statement` | The statement as it is registered |
| `GET /tlog/1/checkpoint` | The newest signed [checkpoint](@/docs/checkpoints.md) |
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

With the service of [your first statement](@/docs/first-statement.md), `curl` can
register it too:

```sh
curl -s -o again.receipt -w '%{http_code} %{content_type}\n' \
  -H 'Content-Type: application/cose' --data-binary @release.statement \
  http://127.0.0.1:8080/entries
```

```text
201 application/cose
```

`curl` checks nothing. `scitt-client` does.

## Errors

Every 4xx and 5xx has a body of
[RFC 9290](https://www.rfc-editor.org/rfc/rfc9290.html), CBOR with a title and a
detail:

```sh
curl -s -o problem.cbor -w '%{http_code} %{content_type}\n' http://127.0.0.1:8080/entries/1
```

```text
400 application/concise-problem-details+cbor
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
| `chain` | 400 | Rejected | This version takes no certificates |
| `query` | 400 | Malformed request | `alg` is one number in decimal |
| `locator` | 400 | Invalid locator | An entry is named by 64 lowercase hexadecimal digits |
| `entry`, `checkpoint`, `tile`, `statements`, `path` | 404 | Not Found | There is no such thing |
| `algorithm` | 404 | Not Found | The service has no receipts with the algorithm of `alg` |
| `key` | 404 | No such key | There is no key with this identifier |
| `method` | 405 | Method Not Allowed | `Allow` names the right one |
| `time` | 408 | Request Timeout | The statement did not arrive within 10 seconds |
| `storage` | 500 | Internal Server Error | The log failed, and the statement may or may not be in it. The service stops |
| `queue` | 503 | Service Unavailable | Too many requests wait. Try again after `Retry-After` |
| `read-only` | 503 | Service Unavailable | The disk is almost full, or the [anchor file](@/docs/backup.md) does not confirm the log |

Other rules of the hash-only form are 400 `Rejected` too: `hash-algorithm`,
`digest-length`, `header-not-allowed`, `header-length`, `claim-not-allowed`,
`claim-length`, `claim-character`, `unprotected-not-allowed`, `certificates` and
`statement-length`. The [specification](@/docs/spec.md) has them.

A 503 means that the statement was not registered. After a 500 nobody knows: ask
for `GET /entries/{id}` once the service runs again.
