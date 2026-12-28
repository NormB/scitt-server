+++
title = "Post-quantum"
description = "What the programs require, what that protects and what not, how to serve older peers, and what it costs."
weight = 21

[extra]
group = "how-to"
+++

A large quantum computer could one day break the signatures and the key exchange that most programs use
today. A log lives for many years, so scitt-server uses algorithms that are made to withstand that, and
refuses others unless you allow them. [Post-quantum](@/docs/glossary.md#post-quantum) is the word for these
algorithms, and *classical* for the older ones.

If you use `scitt-client` and `scitt-server` with each other, you have nothing to do. You notice it when
something older connects:

| You have | What happens | What to do |
|---|---|---|
| `curl` or a browser with OpenSSL before 3.5, or another client without ML-KEM | `handshake failure` | [Use a newer one, or let it in](#older-peers-and-what-they-cost) |
| An issuer with an ECDSA or RSA key | The service refuses its statements | [Allow this one issuer](@/docs/policy.md#an-issuer-without-ml-dsa) |
| A receipt of another service with a classical signature | `verify` ends with status 11 | `--allow-classical-signatures`, if you accept it |

## Test a connection

This shows which key exchange and which signature a service uses. It needs OpenSSL 3.5 or later, and goes on
from [your first statement](@/docs/first-statement.md):

```sh
openssl s_client -connect localhost:8443 -CAfile tls/ca.pem </dev/null 2>/dev/null \
  | grep -E 'Negotiated TLS1.3 group|Peer signature type'
```

```text
Peer signature type: mldsa65
Negotiated TLS1.3 group: X25519MLKEM768
```

`MLKEM` in the group means that traffic which somebody records now is protected from a later quantum computer.
For a service with a
certificate of a public authority, the signature type is a classical one. That is
[normal today](#what-it-does-not-protect).

## What the programs require

A weaker algorithm is always an option with a name that says so. The reasons are in
[decision D19](@/docs/decisions.md).

| Where | Default | The weaker choice |
|---|---|---|
| **Connections** | TLS 1.3 with ML-KEM only, on this machine too | `--allow-classical-tls`, of `scitt-server serve` and of the client. `--plain-http` for a proxy on the same machine |
| **Connections to witnesses and logs** | The same | `--allow-classical-tls-to-witnesses`, `-to-logs`, `-to-log` |
| **Certificates for TLS** | ML-DSA is asked for first, and a classical one is taken | `--require-post-quantum-certificate` is the **stronger** choice, see [TLS](@/docs/tls.md#two-certificates) |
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

- **Who a public server is.** As far as we know no public authority issues certificates with
  ML-DSA. A classical one matters against an attacker who has a quantum computer at the time of
  the connection, not against one who records it. With an authority of your own, both sides
  can [use and demand ML-DSA](@/docs/tls.md#two-certificates).
- **Statements with a classical signature.** A post-quantum receipt still shows
  that such a statement was in the log at a time.
- **Anything, if ML-KEM or ML-DSA has a flaw** that nobody knows yet.
- **Validation.** The algorithms are standards of NIST. The programs are not
  validated under FIPS 140-3, and the project does not say so.

## What stays classical, and why

| What | Why | What you can do |
|---|---|---|
| Certificates of public authorities | As far as we know none issues ML-DSA | An authority of your own, and `--require-post-quantum-certificate` |
| X25519, P-256 and P-384 in the key exchange | They are joined with ML-KEM: an attacker has to break both | Nothing is needed |
| Witnesses with an Ed25519 key | Their operators chose it | A quorum that needs witnesses with ML-DSA-44 |
| What the options in the first table let in | Older peers | Leave them out |
| The signed statements about the releases and the image | GitHub and Sigstore make them, with ECDSA | Build from the source |
| Signatures of the commits | As far as we know GitHub checks none with ML-DSA | Nothing yet |
| The connection between a proxy and its clients | The service does not see it | Set the proxy up for ML-KEM |

[Decision D24](@/docs/decisions.md) has the whole list.

## See what you have

- `scitt-client verify` names each signature and says whether it is post-quantum. A
  classical one that is needed does not count, and ends it with status 11.
- `scitt-client inspect` shows the algorithm of a receipt as label `1` of the
  protected header: `-49` is ML-DSA-65, `-50` ML-DSA-87, and `-7` ES256.
- `scitt-server verify` names each issuer with classical entries, and how many.
- The [metrics](@/docs/monitoring.md) count entries, TLS connections and certificates of
  both kinds.

The algorithm of the receipts can be changed with a [new key](@/docs/change-keys.md). That
of the checkpoints is always ML-DSA-44.

## Older peers, and what they cost

| Peer | By default | What lets it in, and the cost |
|---|---|---|
| A TLS client without ML-KEM, such as one on OpenSSL before 3.5 | Refused. The service says so on standard error | `scitt-server serve --allow-classical-tls`. Its traffic can be recorded now and read later. The service warns at every start |
| A client that knows no ML-DSA | Cannot check the receipts | `init --classical-receipt-key`, or [later](@/docs/change-keys.md#a-key-for-clients-that-do-not-know-ml-dsa). The client asks with `?alg=-7`. Whoever trusts that key trusts a classical signature |
| An issuer that signs with ES256, for example | Refused | [`--classical-issuer`](@/docs/policy.md#an-issuer-without-ml-dsa). The policy is in the log, so everybody sees it |
| A service without ML-KEM or ML-DSA | `scitt-client` sends it nothing | `--allow-classical-tls` and `--allow-classical-receipt`, for one call |

**Behind a proxy** the connection of the client ends at the proxy. The proxy then
has to have ML-KEM, and `scitt-server` cannot check that.

## The price

- **Size.** A statement with ML-DSA-65 has about 3.5 KB, one with ES256 0.25 KB.
  A receipt has about 4 KB in place of 0.9 KB.
- **Interoperability.** Many SCITT services and clients do not know ML-DSA yet.

## Next

- [TLS](@/docs/tls.md): certificates with ML-DSA, and older clients.
- [Cryptography](@/docs/cryptography.md): every algorithm with its standard.
