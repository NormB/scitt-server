+++
title = "Be a witness"
description = "Sign the checkpoints of the logs of other operators, so that none of them can show two versions of itself unseen."
weight = 33

[extra]
group = "how-to"
+++

An operator could show different logs to different people. A witness stands against that:
it signs a [checkpoint](@/docs/checkpoints.md) of a log only if that extends the last one
that it signed for the same log. Whoever asks for checkpoints with its signature then sees
one log, as long as the witness is honest.

`scitt-server witness` is such a witness, by
[tlog-witness](https://c2sp.org/tlog-witness@v1.1.0). It works with every log that speaks
this protocol. For your own log, [ask witnesses](@/docs/witnesses.md).

This page goes on from [change the keys](@/docs/change-keys.md): the service runs, and is
the log that the witness watches.

## What it is worth

- **A witness that the operator of the log runs adds nothing.** It has to be somebody
  else.
- If two operators witness each other, each log has one witness, the other operator. That
  one alone can then help to hide a second version. More witnesses that know nothing of
  each other are worth more.
- A witness does not judge what is in a log. It does not even see it.

## Make a witness

The name is for ever: a domain name of yours, without `https://`.

```sh
scitt-server witness init --data ./witness --name witness.example/w1 | tail -n 1
```

```text
scitt-server witness serve --data ./witness --logs FILE --tls-cert cert.pem --tls-key key.pem
```

Give `witness/witness-public-keys.txt` to the logs, and to those who check their
checkpoints.

## Name the logs

One line for each log, 32 at most: the word `log`, its key line and its URL. The operator
of the log gives you the key line. It is the first one of `checkpoint-public-keys.txt`:

```sh
key=$(head -n 1 log/checkpoint-public-keys.txt)
echo "log $key https://localhost:8443/tlog/1" > logs.txt
```

Never give the checkpoint key of a log to somebody else, not even to a witness: this file
has public keys only.

## Run it

<!-- docs-test: background listening on -->
```sh
scitt-server witness serve --data ./witness --logs logs.txt \
  --ca tls/ca.pem --listen 127.0.0.1:8444 \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
log: localhost:8443/tlog/1, not signed yet
…
listening on 127.0.0.1:8444, https
```

For others to reach it, it needs a certificate of a public authority or a proxy with one, as
the [service](@/docs/tls.md) does. The [limit of connections](@/docs/limits.md) for each
address holds here too. `--metrics` serves numbers for each log: the size and the
time of the last signature, how many forks it saw, and why it signs nothing.

At each start the witness asks every log that has a URL for its checkpoint, and signs
nothing for a log that has not answered. It says so on standard error and asks again.

## Ask for a signature

That is the work of the [log](@/docs/witnesses.md). To see what it does, ask by hand. The
first request needs no proof: the size 0, an empty line and the checkpoint. The answer is the
signature of the witness, or 503 while it has not asked the log yet:

```sh
curl -s --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint > signed.txt
printf 'old 0\n\n' | cat - signed.txt > request.txt
curl -sf --retry 10 --retry-delay 1 --cacert tls/ca.pem --data-binary @request.txt \
  https://localhost:8444/add-checkpoint | cut -d ' ' -f 1,2
```

```text
<dash> witness.example/w1
```

Each later request needs a proof that the log only grew. The crate
[`scitt`](https://docs.rs/scitt) writes these requests, and its module `witness` answers
them.

Everybody can read the last checkpoint that the witness signed. The address has the
SHA-256 of the name of the log:

```sh
name=$(head -n 1 signed.txt)
hash=$(printf %s "$name" | sha256sum | cut -d ' ' -f 1)
curl -s --cacert tls/ca.pem "https://localhost:8444/$hash/checkpoint" | grep -c witness.example/w1
```

```text
1
```

## If a log shows two versions

The witness signs only one of them. It keeps the first two checkpoints that contradict
each other for good, both signed by the log:

```sh
scitt-server witness evidence --data ./witness
```

```text
nothing is kept
```

- `FORK` is a proof that the log has two versions. Publish it.
- `NO PROOF` is not one: a checkpoint came with a wrong proof. Anybody can send that.

## What an operator of a witness must never do

- **Never start it from a backup or an older copy of its directory.** It has forgotten
  what it signed since, and could sign a second version of a log. Make a new witness with
  another name instead. At a start the witness finds an older copy only if the log shows a
  newer signature, and a log that hides something shows none.
- **Never edit its state**, also if the clock was wrong. Each signature has a time that
  never goes back. If one was too late, wait until that time has passed, or make a new
  witness.
- **Never use `--confirm-clock` without looking at the clock.** It is for one start, after
  a log was silent for more than 366 days.

A log that is taken out of the file and put back keeps its state.
