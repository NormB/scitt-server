+++
title = "What it does, and what not"
description = "What you get, who it is for, whether you can keep a log for internal records only, and what it does not do."
weight = 10

[extra]
group = "start"
+++

Read this if you want to know whether scitt-server is for you. To see it work first,
[get started](@/docs/getting-started.md).

## What you get

- **Checks without a network.** A [receipt](@/docs/glossary.md#receipt) is a file of about 4 KB. With it, the
  statement and two public keys, yours and that of the service, anyone can check your file, also when the
  service is gone. See [what a receipt proves](@/docs/first-statement.md#the-receipt).
- **Your files stay with you.** Only the [fingerprint](@/docs/glossary.md#digest) of the file goes into the log.
  The service refuses statements that carry content.
- **You decide who may write.** A list of names and keys says who can register. The list is in the log too, so
  everybody sees each change of it. See [let somebody in](@/docs/policy.md).
- **Nothing else to run.** One program and one directory. No database server and no queue. TLS, backup and
  numbers for Prometheus are built in. See [run it under systemd](@/docs/systemd.md).
- **It notices an old backup.** If somebody starts the service from an older copy, it says so and registers
  nothing, so no entry is lost unseen. See [backup](@/docs/backup.md).
- **Others can watch the log.** [Witnesses](@/docs/glossary.md#witness) are independent servers that sign how
  long the log is and what its fingerprint is. So a log that was changed later does not fit what they signed.
  And anybody can keep a [copy](@/docs/copies.md) that checks every entry.

## Who it is for

- **You run a service for others:** [systemd](@/docs/systemd.md) or a [container](@/docs/container.md),
  [TLS](@/docs/tls.md), [backup](@/docs/backup.md), [monitoring](@/docs/monitoring.md),
  [limits](@/docs/limits.md) and [sizing](@/docs/sizing.md).
- **You sign files:** the [client](@/docs/client.md), and its exit statuses for your scripts.
- **You check files of others:** a receipt shows that the service recorded a statement. A
  [proof](@/docs/proofs.md) shows more: independent witnesses signed the same log. Ask for a proof if you do
  not want to trust the service alone.
- **You write programs:** the [HTTP interface](@/docs/http-api.md), the [library](@/docs/library.md) for Rust,
  and [tools for an AI agent](@/docs/agents.md).

## Can I use it for internal records only? {#internal}

Yes. Run your own service in a network that only your people can reach. The service asks nobody who reads for
a password, so the network decides who can see the entries.

Think about who has to believe the log. Whoever runs the server could throw it away and make another one. So
let another department run it, or give the receipts to those who will check later: a receipt from the first
log still shows what was in it.

## What it does not do

- **It does not say that a statement is true.** A receipt shows that somebody signed this and that it was
  recorded. The time is what the clock of the service said.
- **It does not store your files.** Keep them yourself.
- **It cannot delete an entry.** So never put [personal data](@/docs/personal-data.md) into one.
- **It does not prove alone that everybody sees the same log.** The [operator](@/docs/glossary.md#operator), who
  runs the service, could show different logs to different people. Independent
  [witnesses](@/docs/witnesses.md) stand against that, and whoever checks has to
  [choose them](@/docs/proofs.md).
- **It does not notice a revoked certificate.** An [issuer](@/docs/glossary.md#issuer), who signs, can be known
  by a [certificate](@/docs/issuer-certificates.md) in place of a key. Nobody asks then whether the certificate
  was revoked.

No independent audit has been made. [Status](@/docs/status.md) has the whole list, and the
[threat model](@/docs/threat-model.md) says what you have to trust an operator for.

## Post-quantum by default

A log is checked for years, and traffic can be recorded today and read later. A large quantum computer could
break the usual algorithms one day. So both programs require *post-quantum* algorithms, which are meant to
resist it: ML-KEM for connections and ML-DSA for signatures. They are standards of the American institute NIST,
with the numbers FIPS 203 and 204.

Each weaker choice is an option with a name. The price is larger files, and older clients that cannot connect:
`curl` needs OpenSSL 3.5, for example. [Post-quantum](@/docs/post-quantum.md) has the reasons, and how to let
older clients in.

## Next

- [Get started](@/docs/getting-started.md): see it work on your machine.
- [Compare it](@/docs/comparison.md) with signed checksums and with other services.
