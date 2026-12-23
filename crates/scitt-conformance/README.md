# scitt-conformance

Tests any [SCITT](https://www.rfc-editor.org/rfc/rfc9943.html) transparency service
from outside against RFC 10103, the SCITT Reference APIs (SCRAPI), and the receipts
that it gives against RFC 9942 and RFC 9943. One check for each requirement, each
with its section and whether it is a MUST or a SHOULD.

It is a program of this project, and no official test of the IETF or of its SCITT
working group.

RFC 10103 waits for its publication. The program follows the
[final text](https://www.rfc-editor.org/authors/rfc10103.txt) that the RFC Editor
has.

**Use it on a service of yours, or with the consent of its operator.**

```sh
cargo install --locked --git https://github.com/NormB/scitt-server scitt-conformance
```

It needs Rust 1.85 and a C compiler.

## Run it

Without a statement it registers nothing, and tests the keys and the refusals only:

```sh
scitt-conformance --url https://log.example
```

For the rest it needs what your service accepts, because every service has another
policy. Either a signed statement:

```sh
scitt-conformance --url https://log.example --statement statement.cose
```

Or the private key and the name of an issuer. Each run then signs a new statement,
and the program can also send good signatures over missing headers:

```sh
scitt-conformance --url https://log.example \
  --key issuer.pem --issuer https://issuer.example \
  --json report.json
```

| If your service | Then |
|---|---|
| wants certificates in the statement | `--certificates chain.pem`, the issuer's first |
| wants a token | `--token-file FILE`, sent as `Authorization: Bearer` |
| has another URL in its answers than in `--url` | `--public-url URL` |
| needs something in every query | `--query api-version=1` |
| has a certificate of your own authority, or of `scitt-server cert create` | `--ca ca.pem` |
| has no ML-KEM (FIPS 203) in TLS | `--allow-classical-tls` |
| has to show a certificate with ML-DSA (FIPS 204) | `--require-post-quantum-certificate` |
| has `http` only, on a loopback address | `--allow-http` |

`--list` prints every check and sends nothing.

## What it does to the log

- It makes **1 entry**, or 2 if the service answers with 202 and does not know a
  statement again. Without a statement it makes none. The report names them.
- The other statements that it sends are ones that a service has to refuse. If one is
  registered all the same, the check fails and the report has it as `WRONG ENTRY`.
  With `--key`, up to 3 of them have a good signature and lack a header of RFC 9943
  section 6: a service that does not check these headers makes **up to 3 more
  entries**. The program says the number before it sends anything.
- It sends about 20 requests, one after the other, and waits as `Retry-After` says.
  It looks for the rate limit only with `--rate-limit-requests NUMBER`: that is a
  load, and your address can be locked out for a while.
- If the service stays busy, or asks for a wait of more than 15 seconds, the run ends
  there.
- It follows no redirect and asks no other host. If your URL redirects, give it the
  other one.

## What the result means

```text
PASS        register-location       MUST    RFC 10103 2.3.1, 2.3.2
FAIL        resolve-no-store        SHOULD  RFC 10103 2.4.2
            GET /entries/7f3a: Cache-Control is ""
NOT-TESTED  key-raw                 MUST    RFC 10103 2.2
            no key has a kid that a URL can have as it is
```

| Exit status | Meaning |
|---|---|
| 0 | No requirement is broken, as far as it was tested |
| 1 | A requirement is broken; a SHOULD counts with `--strict` only |
| 2 | The command line is wrong |
| 3 | A file or the URL cannot be used |
| 4 | The service did not answer |
| 5 | Nothing is broken, but a part was not tested: the statement got no receipt, or the service was too busy |

In CI, `--allow CHECK` lets a check fail that you know of.

A pass does not mean that the service conforms to the RFC:

- Some requirements cannot be seen from outside. `--list` names them.
- No document says what the entry of a log is for a tree of RFC 9162. The program
  tries the SHA-256 of the statement with an empty unprotected header, and that
  statement itself. If yours is another, `receipt-verifies` fails: say
  `--entry-rule other`, and it is not tested. Receipts of
  [scitt-ccf-ledger](https://github.com/microsoft/scitt-ccf-ledger) are checked, too.
  Other kinds of trees are not.
- `keys-thumbprint` knows thumbprints with SHA-256 only.
- `rate-limit` needs a 429. If the service closes the connection instead, it is not
  tested.
- The receipts are checked with the keys that the service sends. That tests the
  service. It does not show that its log is honest.

It speaks HTTP/1.1: a service with HTTP/2 only ends with the status 4. Of an answer
it reads 1 MiB, and of a key set 256 keys. The report says when there was more.

The rules are in the [specification](../../docs/spec.md), section 22. In the CI of
this project the program runs against `scitt-server`, against a service with a fault
for each check, and against scitt-ccf-ledger in a container.

[AI_POLICY.md](https://github.com/NormB/scitt-server/blob/main/AI_POLICY.md) says how
AI coding agents take part in the work.
