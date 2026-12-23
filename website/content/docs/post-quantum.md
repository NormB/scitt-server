+++
title = "Post-quantum"
description = "What is post-quantum today and what the next release requires, what that protects, how to use it now, and how to serve older peers."
weight = 21

[extra]
group = "how-to"
+++

From 0.1.0-alpha.3 on, post-quantum algorithms are required by default: a weaker
one is an explicit choice that has a name and can be seen. In 0.1.0-alpha.2 they
are there, and you choose them. The reasons are in
[decision D19](@/docs/decisions.md).

| Where | Today, 0.1.0-alpha.2 | From 0.1.0-alpha.3 |
|---|---|---|
| **Connections** | X25519MLKEM768 comes first; a peer without it gets a classical exchange | TLS 1.3 with ML-KEM only |
| **Receipts** | ML-DSA-65 with `init --algorithm ml-dsa-65`, else ES256 | ML-DSA-65 or ML-DSA-87. ES256 as a second receipt comes with a later version |
| **Checkpoints** | ML-DSA-44 beside Ed25519, in a log with ML-DSA receipts | ML-DSA-44 always |
| **Operator key** | The algorithm of the receipts | ML-DSA-65 or ML-DSA-87 |
| **Issuers** | ML-DSA-65 and ML-DSA-87 are accepted, and classical algorithms too | ML-DSA only, unless the policy admits a classical algorithm for an issuer |

## What it protects

| Algorithm | Standard | Protects |
|---|---|---|
| ML-KEM | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), in TLS 1.3 by [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) | Traffic that somebody records today and could read later with a quantum computer |
| ML-DSA | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), in COSE by [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) | Signatures, for the years a log lives. Whoever can forge a classical signature one day can make a receipt or a statement with a date of today |

X25519MLKEM768 joins ML-KEM-768 with the classical X25519, so an attacker has to
break both. The SHA-256 of the tree is not weakened by known quantum attacks in a
way that matters here.

[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) deprecates ECDSA, EdDSA
and RSA signatures after 2030 and disallows them after 2035. A receipt that has to
be checked after that needs ML-DSA.

## What it does not protect

- **Who the server is.** TLS certificates are classical. That matters against an
  attacker who has a quantum computer at the time of the connection, not against
  one who records it.
- **Statements with a classical signature.** A post-quantum receipt still shows
  that such a statement was in the log at a time.
- **Anything, if ML-KEM or ML-DSA has a flaw** that nobody knows yet.
- **Validation.** The algorithms are standards of NIST. The programs are not
  validated under FIPS 140-3, and the project does not say so.

## Use it today

Everything on these pages is made with ML-DSA already. Two options do it:

| Command | Option |
|---|---|
| `scitt-client keygen` | `--algorithm ml-dsa-65` |
| `scitt-server init` | `--algorithm ml-dsa-65` |

The algorithm of a log is fixed at `init`: this version has no way to change it.
A policy can already admit ML-DSA only:
[admit post-quantum statements only](@/docs/policy.md#admit-post-quantum-statements-only).

Which algorithm a statement or a receipt has, `inspect` shows as label `1` of the
protected header: `-49` is ML-DSA-65, `-50` ML-DSA-87, and `-7` ES256.

## Older peers, and what they cost

| Peer | Today | From 0.1.0-alpha.3 |
|---|---|---|
| A TLS client without ML-KEM, such as one on OpenSSL before 3.5 | Connects with a classical exchange. Recorded traffic can be read later | Refused, unless the operator starts the service with an option for classical TLS. It warns at every start |
| A client that knows no ML-DSA | Cannot check a receipt of a log made with `--algorithm ml-dsa-65`. A log made with `es256` serves it, with classical receipts only | Cannot check the receipts. A second, classical receipt for such clients comes with a later version |
| An issuer that signs with ES256 | Accepted, if the policy has its key and allows the algorithm | Accepted only if the policy names the algorithm for that issuer. The policy is in the log, so everybody sees it |

What a client does not say is which exchange a connection had. To see it, ask with
OpenSSL 3.5 or later:

<!-- docs-test: skip it needs OpenSSL 3.5 and a service with TLS -->
```sh
openssl s_client -connect log.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | grep 'Negotiated TLS1.3 group'
```

**Behind a proxy** the connection of the client ends at the proxy. The proxy then
has to have ML-KEM, and `scitt-server` cannot check that.

## The price

- **Size.** A statement with ML-DSA-65 has about 3.5 KB, one with ES256 0.25 KB.
  A receipt has about 4 KB in place of 0.9 KB.
- **Interoperability.** Many SCITT services and clients do not know ML-DSA yet.
