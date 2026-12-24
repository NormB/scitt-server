+++
title = "Ask witnesses"
description = "Let others sign the checkpoints of your log, so that nobody has to take your word that there is only one."
weight = 34

[extra]
group = "how-to"
+++

An operator could show different logs to different people. Witnesses stand against that: each
signs a [checkpoint](@/docs/checkpoints.md) of the log only if it extends the last one that
it signed. The log names them in its policy, sends them each new checkpoint and keeps their
signatures.

This page goes on from [be a witness](@/docs/witness.md): the log and a witness run on one
machine. That is enough to try it, and worth nothing: **a witness that you run yourself adds
nothing.**

## Find witnesses

Ask operators who are independent of you and of each other. Each gives you its key line and
its URL, and gets two things from you: the first line of `checkpoint-public-keys.txt`, and the
URL of your log, which ends in `/tlog/1`.

With 2 of 3 witnesses, one dishonest witness is enough to help hide a second log. With 3 of 4
it takes two, and with half of them or fewer none at all.

## Name them

A file has the witnesses, and how many have to sign. For three of them, of which two are
enough:

```text
witness w1 witness.example/w1+13b30043+Bi... https://witness.example
witness w2 other.example/w+86fa1b2c+Bk... https://other.example
witness w3 third.example+5520ad91+BqT... https://third.example
group enough 2 w1 w2 w3
quorum enough
```

The format is [tlog-policy](https://c2sp.org/tlog-policy). Here there is one:

```sh
key=$(head -n 1 witness/witness-public-keys.txt)
printf 'witness w1 %s https://localhost:8444\nquorum w1\n' "$key" > witnesses.txt
```

Put them into the policy, which takes the same three steps as every
[change](@/docs/policy.md). A new log takes the file with `init --witnesses`:

<!-- docs-test: stop -->
```sh
scitt-server policy next --data ./log --witnesses witnesses.txt > witnesses.json
scitt-server policy sign --key operator-key.pem --out witnesses.cose witnesses.json >/dev/null
scitt-server policy apply --data ./log witnesses.cose
```

```text
in the log as entry <number>, and in force from the next one on
```

## Start both

`--witness-ca` is for the certificate that you made yourself. With one of a public authority
it is not needed:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --witness-ca tls/ca.pem \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

<!-- docs-test: background listening on -->
```sh
scitt-server witness serve --data ./witness --logs logs.txt \
  --ca tls/ca.pem --listen 127.0.0.1:8444 \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

Some seconds later the checkpoint has the signature of the witness, in a line of its own:

```sh
for try in $(seq 60); do
  curl -s --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint > cosigned.txt
  grep -q witness.example/w1 cosigned.txt && break
  sleep 1
done
tail -n 1 cosigned.txt | cut -d ' ' -f 1,2
```

```text
<dash> witness.example/w1
```

## What changes

- **Nobody waits for a witness**, unless you [say so](#let-receipts-wait). A registration is
  answered with a receipt at once. Later `GET /entries/{id}` gives a receipt for the newest checkpoint that enough witnesses signed.
- `/tlog/1/checkpoint` is the newest checkpoint with enough signatures, and 404 before there
  is one. `/tlog/1/checkpoint/newest` is the newest of all.
- **Each start asks the witnesses first**, for ten seconds at most. Nothing is registered
  before that.
- **If a witness shows a checkpoint that this log signed and does not have, nothing is
  registered any more.** It is an older copy, or there are two versions of the log. No option
  lets it go on: [get the lost entries back](@/docs/copies.md#get-lost-entries-back).
- `/entries/{id}/tlog-proof` is a [proof](@/docs/proofs.md) with the signatures of the witnesses.
- Nothing else that a witness answers stops the log. It is reported and tried again.

Watch `scitt_quorum_missing_seconds` in the [metrics](@/docs/monitoring.md). A witness that
is away for a while does no harm; one that is away for good has to be replaced in the policy.

## Let receipts wait

By default a receipt can come before any witness has signed. If the log is lost then, and an
older copy goes on, somebody has a receipt that no witness knows about. The policy can exclude
that, with `--receipt-after-quorum true` of `init` or of `policy next`:

<!-- docs-test: skip the guide goes on without it -->
```sh
scitt-server policy next --data ./log --receipt-after-quorum true > wait.json
```

- `POST /entries` then answers 202, and the receipt comes once enough witnesses have signed a
  checkpoint with the entry. `scitt-client register` waits for it, for 60 seconds at most, and
  then ends with status 6 and the location for `--resume`.
- **It costs time:** on a busy log about the ten seconds of `--witness-interval`.
- **Without enough witnesses no new statement gets a receipt.** They are registered all the same.
  Set an alarm on `scitt_receipts_waiting_seconds` over 60, and choose a quorum that one lost
  witness does not break, such as 2 of 3.
- A receipt alone does not prove that the service kept this rule.

## What it is worth to others

A signature of a witness helps whoever **checks** it, with witnesses of their own choice: a
dishonest log would name those that suit it. A witness says nothing about the entries, the
policy or the times. [Prove what witnesses saw](@/docs/proofs.md) shows how users check it with
`scitt-client`, and the [library](@/docs/library.md) does the same.
