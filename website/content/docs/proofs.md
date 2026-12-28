+++
title = "Prove what witnesses saw"
description = "One file that shows, without a network, that a statement is in a log and that witnesses of your choice signed that log."
weight = 36

[extra]
group = "how-to"
+++

A [receipt](@/docs/glossary.md#receipt) shows that a service registered a statement. It does not show
that the service has the same log for everybody. If you do not want to trust the service for that, take
a proof: one file with the statement, its place in the log, and the signatures of
[witnesses](@/docs/glossary.md#witness) that you chose.

For most uses the receipt is enough. You need a proof if a dispute would be with the operator of the
service.

This page goes on from [ask witnesses](@/docs/witnesses.md): the log and its witness run.

## 1. Say which witnesses count

The log can tell you which ones it names:

```sh
scitt-client fetch-witness-policy --url https://localhost:8443 --ca tls/ca.pem \
  --operator-key log/operator-public-key.pem --out proposal | jq -r '.witnesses[].name'
```

```text
witness.example/w1
```

**The log chose these witnesses, not you.** A dishonest one would name those that suit it. So
make a file of your own: keep the lines of the witnesses that you know, with keys that you got
from them, and choose how many have to sign. Here both are yours, so take the proposal as it is:

```sh
cp proposal my-witnesses
```

With three witnesses, of which two have to sign, the file looks like this:

```txt
log log.example/tlog/1+99be476f+BtdlVjpYXHKf...
witness w1 witness1.example+e5286426+BjxeK68WgkqeL...
witness w2 witness2.example+09a180d4+BpJPYcXtvTAWq...
witness w3 witness3.example+1464ff11+BjE671sSuzOkM...
group most 2 w1 w2 w3
quorum most
```

## 2. Get the proof

```sh
scitt-client fetch-proof --url https://localhost:8443 --ca tls/ca.pem \
  --statement release.statement --witness-policy my-witnesses \
  --out release.tlog-proof | jq .result
```

```text
"ok"
```

The statement goes into the file, with the receipts that it carries. Hand out this one file.

## 3. Check it

This needs no network. `release.txt` is the file from [get started](@/docs/getting-started.md), with its
old content:

```sh
scitt-client verify --proof release.tlog-proof --witness-policy my-witnesses \
  --issuer-key issuer.pem.pub --file release.txt \
  | jq '{result, proof: .proof.result, needed: .proof.witnesses_for_a_second_log}'
```

```text
{
  "result": "ok",
  "proof": "proven",
  "needed": 1
}
```

`needed` says how many dishonest witnesses of your file are enough to help a dishonest log show two
versions of itself. With 2 of 3 it is one, with 3 of 4 it is two, and with 1 of 2 none is needed.

## What it does not prove

- **That everybody sees the same log.** It takes too many dishonest witnesses to hide a second
  one, no more. A witness that the operator of the log runs adds nothing.
- **Anything about the entries.** A witness saw this state of the log, and the log only grew
  since the last one that it saw. It does not look at the entries, the policy or the times.
- **When a witness signed**, except by the word of that witness.

## Next time

Keep `proposal.policy-statement`, the signed policy of the log. Give it as `--known-policy`
the next time: an older policy, or one that contradicts it, is refused.

The file has the format [tlog-proof](https://c2sp.org/tlog-proof), so other programs can check
it. A proof with signatures from before a key was in doubt also settles a receipt under a
[withdrawn key](@/docs/change-keys.md#if-a-receipt-key-was-stolen).

## If it does not work

| Status | Meaning | What to do |
|---|---|---|
| 6 | `pending`: the entry is there, and too few witnesses have signed a checkpoint with it | Try again later. `retry_after` has the seconds, if the service says them |
| 10 | `no-proof`: the service has no such entry, or gives no proofs | Waiting does not help. Register the statement, or ask the operator |
| 11 | A signature that is needed, of the log or of a witness, is not [post-quantum](@/docs/glossary.md#post-quantum) | `verify --allow-classical-signatures`, if you accept it |
| 14 | `quorum`: the log signed the checkpoint, and too few witnesses of your file did | The message names those that signed. Compare your file with the log's policy, or fetch the proof again |

## Next

- [Keep a copy of a log](@/docs/copies.md), and check every entry yourself.
- [How the log can be checked](@/docs/checkpoints.md).
