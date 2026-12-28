+++
title = "Be a witness"
description = "Sign the checkpoints of other operators' logs, so that none of them can show two versions of itself unseen."
weight = 34

[extra]
group = "how-to"
+++

An operator could show you one log, and somebody else another one. A witness makes that hard: it
signs each state of a log, called a [checkpoint](@/docs/glossary.md#checkpoint), only if the log
just grew since the last time. Run one if another operator asks you to. It needs little, and it
never sees what is in the log.

If you look for witnesses for your own log, read [ask witnesses](@/docs/witnesses.md).

**A witness that the operator of the log runs adds nothing.** Here you run both on one machine to
try it. In real use the witness is somebody else, on another machine.

This page goes on from [change the keys](@/docs/change-keys.md): the service runs at
`https://localhost:8443`, and is the log that the witness watches.

## 1. Make a witness

The name is for ever: a domain name of yours, without `https://`.

```sh
scitt-server witness init --data ./witness --name witness.example/w1 | tail -n 1
```

```text
scitt-server witness serve --data ./witness --logs FILE --tls-cert cert.pem --tls-key key.pem
```

Give `witness/witness-public-keys.txt` to the operators of the logs, and to those who check their
checkpoints.

## 2. Name the logs

One line for each log, 32 at most: the word `log`, its key line and its URL. The operator of the log
gives you the key line. It is the first one of `checkpoint-public-keys.txt`:

```sh
key=$(head -n 1 log/checkpoint-public-keys.txt)
echo "log $key https://localhost:8443/tlog/1" > logs.txt
```

This file has public keys only. No operator should ever give you another one.

## 3. Run it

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

At each start the witness asks every log for its checkpoint, and signs nothing for a log that has
not answered. It says so on standard error and asks again.

For others to reach it, it needs a [certificate](@/docs/tls.md#a-certificate-from-a-public-authority)
that they trust. The release has a [unit for systemd](@/docs/systemd.md#a-witness), and
`--metrics` serves [numbers](@/docs/monitoring.md) for each log.

## 4. See it sign

The log sends its checkpoints by itself, once [it names you](@/docs/witnesses.md). To see one
signature now, do the work of the log by hand. The first request has the size 0, an empty line and
the checkpoint:

```sh
curl -s --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint > signed.txt
printf 'old 0\n\n' | cat - signed.txt > request.txt
curl -sf --retry 10 --retry-delay 1 --cacert tls/ca.pem --data-binary @request.txt \
  https://localhost:8444/add-checkpoint | cut -d ' ' -f 1,2
```

```text
<dash> witness.example/w1
```

That line is the signature. While the witness has not asked the log yet, the answer is 503, and `curl`
tries again. Each later request needs a proof that the log only grew.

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
each other for good, both signed by the log. Look now and then, or watch the metrics:

```sh
scitt-server witness evidence --data ./witness
```

```text
nothing is kept
```

- `FORK` is a proof that the log has two versions. Publish it.
- `NO PROOF` is not one: a checkpoint came with a wrong proof. Anybody can send that.

## What you must never do

- **Never start it from a backup or an older copy of its directory.** It has forgotten
  what it signed since, and could sign a second version of a log. Make a new witness with
  another name instead. At a start the witness finds an older copy only if the log shows a
  newer signature, and a log that hides something shows none.
- **Never edit its state**, also if the clock was wrong. Each signature has a time that
  never goes back. If one was too late, wait until that time has passed, or make a new
  witness.
- **Never use `--confirm-clock` without looking at the clock.** It is for one start, after
  a log was silent for more than 366 days.

A log that is taken out of `logs.txt` and put back keeps its state.

## What it is worth

If two operators witness each other, each log has one witness, the other operator. That one alone can
then help to hide a second version. More witnesses that know nothing of each other are worth more.

The protocol is [tlog-witness](https://c2sp.org/tlog-witness@v1.1.0), so this witness works with other
logs that speak it. The crate [`scitt`](https://docs.rs/scitt) has both sides in its module
`witness`.

## If it does not work

- **`not signed yet` does not go away:** the witness does not reach the log. Its standard error has the
  reason. For a log with a certificate that its operator made, give `--ca`.
- **The log says that the witness does not know it:** the key line in `logs.txt` is not the one of the
  log, or the witness was not started again after a change.
- Everything about the connection: [when something goes wrong](@/docs/errors.md).

## Next

- [Ask witnesses](@/docs/witnesses.md): the other side, which goes on from here.
