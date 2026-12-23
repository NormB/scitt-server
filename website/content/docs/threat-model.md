+++
title = "Threat model and limits"
description = "What a service protects against, what it does not, and whom you have to trust today."
weight = 34

[extra]
group = "concepts"
+++

In this version **the users of a service have to trust its operator**. The table
says for what. The [design](@/docs/design.md) has the longer version, with what is
planned.

## Whom to trust for what

| You trust | For |
|---|---|
| The issuer | That its statement is true. A receipt never says so |
| The operator | That there is one log, that the time is right, and that nothing is refused in secret |
| Your own copy of the public key | That a receipt is from this service |
| The machine of the service | That its keys were not stolen |

## Attacks

| Who | What | What is there | What remains |
|---|---|---|---|
| Somebody on the network | Reads or changes traffic | TLS; statements and receipts are signed | They see who talks to whom |
| Somebody who records traffic | Reads it years later with a quantum computer | TLS only with ML-KEM | A classical connection, if the operator allows it with `--allow-classical-tls` |
| Any client | Sends many requests | Limits on size, time, connections and waiting requests | **No rate limits.** A flood needs help from the network |
| Any client | Sends malformed input | Strict parsing, limits, fuzzing, no `unsafe` | Faults in libraries |
| A listed issuer | Registers false statements, or text dressed as a digest | It is signed in its name, for ever; the policy can remove it | What is registered stays |
| Somebody with the database | Changes, removes or reorders entries | Each start and `verify` find it | **A changed time is not found**: it is not in the tree |
| A careless operator | Restores an old backup | The [anchor file](@/docs/backup.md) | A copy elsewhere, with an anchor file of its own |
| A dishonest operator | Shows two versions of the log, or backdates | Kept checkpoints prove it, if somebody compares them | **No witnesses**, so nobody has to notice |
| A thief of the receipt key | Forges receipts | | Whoever checks receipts only |

## What a receipt shows

`scitt-client verify` prints both lists each time:

| Proven | Not proven |
|---|---|
| The holder of the issuer's key signed the statement | That the key belongs to that issuer: you say so by giving it |
| The file is the one of the statement | That what the issuer states is true |
| The holder of the service's key signed a log with this statement in it | When it was registered, and at which place in the log |
| | That everybody sees the same log |
| | That there is no newer statement about the same subject |

## Personal data

A log cannot forget. Its entries are public, and there is no command to remove
one.

- Never put a name, a number or an address in the issuer or the subject.
- A digest of something that can be guessed is not anonymous: whoever tries all
  values finds it. Sign a record that also holds 128 random bits, and keep the
  record yourself.
- The service checks the form of a statement, not its meaning. 32 bytes of digest
  could be 32 bytes of text.

## Report a problem

A way to do more than this page says is a security problem: report it privately,
as the
[security policy](https://github.com/NormB/scitt-server/blob/main/SECURITY.md)
describes.
