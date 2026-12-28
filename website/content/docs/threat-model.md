+++
title = "Threat model and limits"
description = "What a service protects against, what it does not, and what you have to trust its operator for."
weight = 44

[extra]
group = "concepts"
+++

You are about to rely on a receipt, or to run a service that others rely on. This page says what is then
safe by calculation, and for what you still have to trust somebody. The
[design](@/docs/design.md) has the longer version, with what is planned.

Three questions to begin with:

- **Can the operator change my entry later?** Not without being found: your receipt stays valid and
  no longer fits the log. A [copy](@/docs/copies.md) and a witness notice it too.
- **Can the operator show me one log and you another?** Yes, if nobody else looks. That is a
  [fork](@/docs/glossary.md#fork), and [witnesses](@/docs/witnesses.md) are there to find it.
- **Is a registered statement true?** The service does not know. It checks who signed, not what.

## Whom to trust for what

| You trust | For |
|---|---|
| The [issuer](@/docs/glossary.md#issuer) | That its statement is true. A receipt never says so |
| The [operator](@/docs/glossary.md#operator) | That there is one log, that the time is right, and that nothing is refused in secret |
| Your own copy of the public key | That a receipt is from this service |
| The machine of the service | That its keys were not stolen |

To trust the operator less, name [witnesses](@/docs/witnesses.md), or keep a [copy](@/docs/copies.md)
of the log yourself.

## Attacks

The last column is what you have to accept, or do something about yourself.

| Who | What | What is there | What remains |
|---|---|---|---|
| Somebody on the network | Reads or changes traffic | TLS; statements and receipts are signed | They see who talks to whom |
| Somebody who records traffic | Reads it years later with a quantum computer | TLS only with ML-KEM | A classical connection, if the operator allows it with `--allow-classical-tls` |
| Somebody who can break classical signatures | Takes the place of the service | A [certificate with ML-DSA](@/docs/tls.md#two-certificates), and a client that demands it | A classical certificate, which every public service has as far as we know |
| Any client | Sends many requests | Limits on size, time and waiting requests, and [limits for each client](@/docs/limits.md) | A flood from many addresses needs help from the network |
| Any client | Takes the memory for answers from others | A limit for all, and a [share for each address](@/docs/limits.md#what-is-limited) | Many addresses. The clients of a proxy that is not named are not told apart |
| Any client | Sends malformed input | Strict parsing, limits, fuzzing, no `unsafe` | Faults in libraries |
| A listed issuer | Registers false statements, or text dressed as a digest | It is signed in its name, for ever; the policy can remove it | What is registered stays |
| Somebody with the database | Changes, removes or reorders entries | Each start and `verify` find it | **A changed time is not found**: it is not in the tree |
| A careless operator | Restores an old backup | The [anchor file](@/docs/backup.md), and the witnesses | A copy elsewhere, with an anchor file of its own |
| A dishonest operator | Shows two versions of the log, or backdates | [Witnesses](@/docs/witnesses.md) sign only one version, and a [proof](@/docs/proofs.md) shows their signatures. A [copy](@/docs/copies.md) notices a second one | **A log whose policy names no witnesses.** Too many dishonest witnesses. The time is still the word of the operator |
| A thief of the key of an issuer | Registers in its name | [`follow --watch-issuer`](@/docs/copies.md#watch-your-name) shows it to the issuer | What is registered stays |
| Somebody who controls an authority that the policy names | Registers in the name of an issuer | The policy shows the [certificate](@/docs/issuer-certificates.md) | **Revocation is not checked** |
| A thief of the receipt key | Forges receipts | The operator [withdraws the key](@/docs/change-keys.md#if-a-receipt-key-was-stolen), and `scitt-client` refuses its receipts | Whoever does not fetch the statement about the keys |
| A thief of the operator key | Admits issuers, names other keys | Each change is an entry that everybody can read, and has to be applied on the server | A thief who has the server too |
| An operator who runs a [witness](@/docs/witness.md) for a log | Helps that log to show two versions | Nothing here can see it | A [quorum](@/docs/glossary.md#quorum) of one: whoever needs more asks several witnesses that know nothing of each other |

## What a receipt shows

`scitt-client verify` prints both lists each time:

| Proven | Not proven |
|---|---|
| The holder of the issuer's key signed the statement | That the key belongs to that issuer: you say so by giving it |
| The file is the one of the statement | That what the issuer states is true |
| The holder of the service's key signed a log with this statement in it | When it was registered, and at which place in the log |
| | That everybody sees the same log |
| | That there is no newer statement about the same subject |
| | That the key of the service was not withdrawn, if you gave no statement about the keys |

## Personal data

A log does not forget. Its entries are public, and this version has no command to
remove one. A log made without [`--allow-removal`](@/docs/policy.md#removal) can never
remove one.

- Never put a name, a number or an address in the issuer or the subject.
- A [digest](@/docs/glossary.md#digest) of something that can be guessed is not anonymous: whoever tries all
  values finds it. Sign a record that also holds 128 random bits, and keep the
  record yourself.
- The service checks the form of a statement, not its meaning. 32 bytes of digest
  could be 32 bytes of text.

[Personal data and the law](@/docs/personal-data.md) shows how to do this, with the commands.

## Report a problem

A way to do more than this page says is a security problem: report it privately,
as the
[security policy](https://github.com/NormB/scitt-server/blob/main/SECURITY.md)
describes.
