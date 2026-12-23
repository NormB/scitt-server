+++
title = "Post-quantum"
description = "What the programs require, what that protects and what not, how to serve older peers, and what it costs."
weight = 21

[extra]
group = "how-to"
+++

Post-quantum algorithms are required by default. A weaker one is an explicit choice
that has a name and can be seen. The reasons are in
[decision D19](@/docs/decisions.md).

| Where | Default | The weaker choice |
|---|---|---|
| **Connections** | TLS 1.3 with ML-KEM only, on this machine too | `--allow-classical-tls`, of `scitt-server serve` and of the client. `--plain-http` for a proxy on the same machine |
| **Connections to witnesses** | The same | `--allow-classical-tls-to-witnesses` |
| **Receipts** | ML-DSA-65, or ML-DSA-87 with `init --algorithm ml-dsa-87` | `init --classical-receipt-key` adds an ES256 key, which signs only for clients that ask for it. `scitt-client register --allow-classical-receipt` takes such a receipt |
| **Checkpoints** | ML-DSA-44 | `init --classical-checkpoint-key` adds Ed25519 beside it |
| **Operator key** | ML-DSA-65 or ML-DSA-87, as the receipts | None |
| **Issuers** | ML-DSA-65 or ML-DSA-87, for certificates too | `--classical-issuer` and `--classical-issuer-root`, of `init` and `policy next`, for one issuer |
| **What `verify` counts** | ML-DSA signatures | `scitt-client verify --allow-classical-signatures` |
| **Your key** | ML-DSA-65 | `scitt-client keygen --algorithm es256` |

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

## See what you have

- `scitt-client verify` names each signature and says whether it is post-quantum. A
  classical one that is needed does not count, and ends it with status 11.
- `scitt-client inspect` shows the algorithm of a receipt as label `1` of the
  protected header: `-49` is ML-DSA-65, `-50` ML-DSA-87, and `-7` ES256.
- `scitt-server verify` names each issuer with classical entries, and how many.
- The [metrics](@/docs/monitoring.md) count entries and TLS connections of both
  kinds.

The algorithm of the receipts can be changed with a [new key](@/docs/change-keys.md). That
of the checkpoints is always ML-DSA-44.

## Older peers, and what they cost

| Peer | By default | What lets it in, and the cost |
|---|---|---|
| A TLS client without ML-KEM, such as one on OpenSSL before 3.5 | Refused. The service says so on standard error | `scitt-server serve --allow-classical-tls`. Its traffic can be recorded now and read later. The service warns at every start |
| A client that knows no ML-DSA | Cannot check the receipts | `init --classical-receipt-key`, or [later](@/docs/change-keys.md#a-key-for-clients-that-do-not-know-ml-dsa). The client asks with `?alg=-7`. Whoever trusts that key trusts a classical signature |
| An issuer that signs with ES256, for example | Refused | [`--classical-issuer`](@/docs/policy.md#an-issuer-without-ml-dsa). The policy is in the log, so everybody sees it |
| A service without ML-KEM or ML-DSA | `scitt-client` sends it nothing | `--allow-classical-tls` and `--allow-classical-receipt`, for one call |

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
