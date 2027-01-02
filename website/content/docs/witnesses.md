+++
title = "Ask witnesses"
description = "Let others sign the checkpoints of your log, so that nobody has to take your word that there is only one."
weight = 36

[extra]
group = "how-to"
+++

You run a log, and its users have only your word that everybody sees the same one. Ask independent
[witnesses](@/docs/glossary.md#witness) to sign each state of it. A witness signs only if the log just
grew, so a second version of the log would get no signature.

You do not need this to try the service. Do it when people outside your organisation rely on the log.

This page goes on from [be a witness](@/docs/witness.md): the log and a witness run on one
machine. That is enough to try it, and worth nothing: **a witness that you run yourself adds
nothing.**

## Who gives what to whom

| You give each witness | Each witness gives you |
|---|---|
| The first line of `checkpoint-public-keys.txt` | Its key line, from `witness-public-keys.txt` |
| The URL of your log, which ends in `/tlog/1` | Its URL |

Ask operators who are independent of you and of each other. With 2 of 3 witnesses, one dishonest
witness is enough to help hide a second log. With 3 of 4 it takes two, and with half of them or
fewer none at all.

## 1. Name them

A file has the witnesses, and how many have to sign. Here there is one:

```sh
key=$(head -n 1 witness/witness-public-keys.txt)
printf 'witness w1 %s https://localhost:8444\nquorum w1\n' "$key" > witnesses.txt
```

For three witnesses, of which two are enough, it looks like this:

```txt
witness w1 witness.example/w1+13b30043+Bi... https://witness.example
witness w2 other.example/w+86fa1b2c+Bk... https://other.example
witness w3 third.example+5520ad91+BqT... https://third.example
group enough 2 w1 w2 w3
quorum enough
```

Each line has a short name, the key line and the URL. The format is
[tlog-policy](https://c2sp.org/tlog-policy).

## 2. Put them into the policy

It takes the same three steps as every [change of the policy](@/docs/policy.md). Stop the service
first. A new log takes the file at once, with `init --witnesses`.

<!-- docs-test: stop -->
```sh
scitt-server policy next --data ./log --witnesses witnesses.txt > witnesses.json
scitt-server policy sign --key operator-key.pem --out witnesses.cose witnesses.json >/dev/null
scitt-server policy apply --data ./log witnesses.cose
```

```text
in the log as entry <number>, and in force from the next one on
```

## 3. Start both

`--witness-ca` is for a certificate that the witness made itself. With one of a public authority
leave it out:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log --witness-ca tls/ca.pem \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

And the witness, if you stopped it:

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

Now your users can [check it](@/docs/proofs.md), with witnesses of their own choice.

## What changes

- **Nobody waits for a witness**, unless you [say so](#let-receipts-wait). A registration is
  answered with a receipt at once. Later `GET /entries/{id}` gives a receipt for the newest
  checkpoint that enough witnesses signed.
- `/tlog/1/checkpoint` is the newest checkpoint with enough signatures, and 404 before there
  is one. `/tlog/1/checkpoint/newest` is the newest of all.
- **Each start asks the witnesses first**, for ten seconds at most. Nothing is registered
  before that.
- `/entries/{id}/tlog-proof` is a [proof](@/docs/proofs.md) with the signatures of the witnesses.

Watch `scitt_quorum_missing_seconds` in the [metrics](@/docs/monitoring.md). A witness that
is away for a while does no harm. One that is away for good has to be replaced in the policy.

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

## If it does not work

- **No signature comes:** the reason is on the standard error of the service, and in the
  [metrics](@/docs/monitoring.md), as `scitt_witness_not_signing`. Often the witness does not have the
  line of your log yet.
- **Nothing is registered any more, and the service says that a witness has a newer checkpoint:** this
  log is an older copy, or there are two versions of it. No option lets it go on:
  [get the lost entries back](@/docs/restore.md).
- Nothing else that a witness answers stops the log. It is reported and tried again.

## Next

- [Prove what witnesses saw](@/docs/proofs.md): what your users do with the signatures.
- [Monitoring](@/docs/monitoring.md): the numbers for each witness.
