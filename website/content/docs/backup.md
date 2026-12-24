+++
title = "Backup and the anchor file"
description = "Copy the log while it runs, restore it, and why an older copy must never go on as the log."
weight = 28

[extra]
group = "how-to"
+++

A backup is what the operator needs to go on. A [copy](@/docs/copies.md) is what everybody
can make, and check.

**An older copy must never go on as the log.** It would give the places of lost
entries to other statements, and contradict receipts that are out. The anchor
file is there to notice that.

This page goes on from [policy and issuers](@/docs/policy.md): the service runs.

## Make a copy

The service can run meanwhile. Check the copy at once:

```sh
scitt-server backup --data ./log --out ./copy
scitt-server verify --data ./copy | head -n 1
```

```text
copied to ./copy; the private keys are not in the copy
ok: https://localhost:8443, 5 entries
```

Copy the private keys once, to another place, and keep them there:

| File | Needed to |
|---|---|
| `receipt-key.pem`, and each other receipt key in use | Give receipts |
| `checkpoint-key.pem`, and `checkpoint-key-ed25519.pem` if there is one | Register anything |
| `operator-key.pem` | Change the policy, or [override](#if-the-anchor-file-is-lost) |

A lost receipt key can be [replaced](@/docs/change-keys.md). Without
`checkpoint-key.pem` the service does not start, and nothing can replace it. A lost operator key is lost for good,
unless the log has [several operators](@/docs/keys.md#several-operators).

After each change of the keys, copy the new private keys too.

## The anchor file

It gets a line for each checkpoint: the size, the root and the time. Its place is
chosen once, with `init --anchor FILE`; the default is beside the directory of the
log.

- Keep it on another disk, and out of what you restore.
- One process has it for itself. A second service on a copied directory names the
  same file and does not start.
- If somebody else changes it, the service stops before it writes anything more.

Each start compares the log with it:

| The anchor file | Then the service |
|---|---|
| Ends with the newest checkpoint of the log | Works |
| Is one line behind, as after a crash | Adds the line and works. A copy that `backup` made registers nothing, until enough witnesses confirm it or the operator overrides |
| Knows more entries, or another tree | Gives receipts, registers nothing. **Nobody can override this** |
| Is missing, empty or further behind | Gives receipts, registers nothing, until enough witnesses confirm the log or the operator overrides |

## What a restored old copy does

Somebody registers a statement after the backup:

```sh
echo "after the backup" > later.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:release:2.2 --out later.statement later.txt >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out later.receipt later.statement >/dev/null
curl -s --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint > kept.txt
```

Then the disk is lost. The copy goes in place, with the keys from their own
backup:

<!-- docs-test: stop -->
```sh
cp -a copy restored
cp -a log/receipt-key.pem log/checkpoint-key*.pem restored/
```

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./restored \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
READ-ONLY: <file> has a checkpoint of 6 entries, and the log has 5: entries are lost, this is an older copy. Receipts are given, and nothing is registered.
…
```

**`READ-ONLY` with more entries in the anchor file than in the log** means that statements were
registered after the backup. An override is refused then. The way out is to
[get those entries back](@/docs/copies.md#get-lost-entries-back) from somebody who has them, with
`scitt-server restore --data ./restored --from SOURCE`. The next start goes on.

A copy that `backup` made compares every entry before it answers, at each start until the log is
confirmed. That can take minutes for a long log. It has the signatures of the
[witnesses](@/docs/witnesses.md) from before the backup. If the policy has named others since those,
`/tlog/1/checkpoint` is 404 until enough of them have signed.

Receipts of the entries that it has are still given. A checkpoint that somebody
kept shows the same, with exit status 3:

<!-- docs-test: exit 3 -->
```sh
scitt-server verify --data ./restored --checkpoint kept.txt
```

**If the first disk is gone**, somebody else may have the lost entries: the operator of a
[copy](@/docs/copies.md), or you, if you keep one. `scitt-server restore` gives them back:
[get lost entries back](@/docs/copies.md#get-lost-entries-back).

Here the first directory is still there, so go back to it:

<!-- docs-test: stop; background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
log:         https://localhost:8443, 6 entries
…
```

## Move the anchor file

Stop the service, move the file, and name the new place with `--anchor` at each
start. If there is still a file at the first place, it is compared too.

## If the anchor file is lost

Nothing then confirms that the log is the newest, so the service registers
nothing. If you are **sure** that it is, the operator says so in three steps:

<!-- docs-test: stop -->
```sh
mv log.anchor lost.anchor
scitt-server override next --data ./log > override.json
scitt-server override sign --key operator-key.pem --out override.cose override.json >/dev/null
scitt-server override apply --data ./log override.cose
```

```text
in the log as entry 6, and in force from the next one on
```

The log now has an entry about it, for everybody to see. If the log ever had more
entries, it contradicts receipts that are out from now on.

## Witnesses find an old copy too

If the policy names [witnesses](@/docs/witnesses.md), each start asks them, for ten seconds
at most, what they know of the log. If one shows a checkpoint that this log signed and does
not have, nothing is registered, and the anchor file gets a line about it. **Nobody can
override this.** If the anchor file is lost, and enough witnesses for the quorum
show that the newest checkpoint is the last that they signed, the log goes on with a new one.
No override is needed then. With `quorum none` every witness with a URL has to show it.

## What this does not find

A copy of the log that runs on another machine with an anchor file of its own. Both then
give the same places to different statements. Witnesses sign only one of the two. Without
witnesses, only two checkpoints of the same size with different roots show it.
