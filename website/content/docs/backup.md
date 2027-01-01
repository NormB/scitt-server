+++
title = "Backup and restore"
description = "Copy the log while it runs, get it back after a broken disk, and what to do when the backup is too old."
weight = 29

[extra]
group = "how-to"
+++

A log is meant to live for years, so plan for a broken disk on the first day. You need two
things: a copy of the log, made often, and a copy of its private keys, made once.

This page goes on from [policy and issuers](@/docs/policy.md): the service runs, and
`operator-key.pem` is outside the directory of the log.

## Make a backup

The service can run meanwhile. Check the copy at once:

```sh
scitt-server backup --data ./log --out ./copy
scitt-server verify --data ./copy | head -n 1
```

```text
copied to ./copy; the private keys are not in the copy
ok: https://localhost:8443, 5 entries
```

`--out` is a new directory each time. Move it to another machine.

### Keep the last copies {#keep-the-last-copies}

From version 0.5 on, `--keep` names each copy by its time, checks it as `verify` does, and then deletes
older ones, those with the fewest entries first:

```sh
scitt-server backup --data ./log --out ./backups --keep 7
```

```text
copied to ./backups/log-<time>; the private keys are not in the copy
```

It deletes a copy only if it made it with `--keep`, if there is no other file in it, and if the new one has all
its entries. So when entries are lost, the copies that still have them stay, and it says `LEFT ALONE`. It does
not compare the signatures of witnesses. The disk needs room for one copy more than you keep.

Nobody else may be able to write in the directory of the copies: it refuses one that others can write to.

[Run it under systemd](@/docs/systemd.md#back-it-up-every-night) has a timer that does this every
night.

## Save the keys once

The keys are not in the copy, so that a copy can lie where others can read it. Save them in a
place of their own:

```sh
mkdir -m 700 key-backup
cp -a log/*.pem log/checkpoint-public-keys.txt key-backup/
```

| File | Without it |
|---|---|
| `checkpoint-key.pem` | **The log cannot go on.** The service does not start, and nothing can replace this key |
| `receipt-key.pem` | The service does not start. The operator can [name a new one](@/docs/change-keys.md) |
| `operator-key.pem`, which you [took off the server](@/docs/first-statement.md#put-the-operator-key-away) | Nobody can change who may register, unless the log has [several operators](@/docs/keys.md#several-operators) |

Save them again after each [change of the keys](@/docs/change-keys.md). Under systemd the keys belong to
another user, and [the command is another one](@/docs/systemd.md#save-the-keys-once).

## Restore it

Say that the disk of the log is broken. Here, stop the service and move the log away:

<!-- docs-test: stop -->
```sh
mv log broken
```

Put the copy in its place, add the keys and start the service as always. Under systemd, use
[these commands](@/docs/systemd.md#put-a-backup-back):

```sh
cp -a copy log
cp -a key-backup/* log/
```

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
log:         https://localhost:8443, 5 entries
…
listening on 127.0.0.1:8443, https
```

That is all if nothing was registered after the backup. How does the service know? Beside the
log is the [anchor file](@/docs/glossary.md#anchor-file), here `log.anchor`. It has a line for each
state of the log, and its last line is the state of this copy.

**So keep the anchor file on another disk than the log,** with `init --anchor FILE`. If one disk
takes both away, the service cannot know whether the copy is the newest. Then
[you have to say it](#if-the-anchor-file-is-lost).

## If the backup is too old

Somebody registers a statement after the backup:

```sh
echo "after the backup" > later.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:release:2.2 --out later.statement later.txt >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out later.receipt later.statement >/dev/null
curl -s --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint > kept.txt
```

(The last command keeps a [checkpoint](@/docs/glossary.md#checkpoint), which is used below.) Now
start the service from the old copy:

<!-- docs-test: stop -->
```sh
cp -a copy restored
cp -a key-backup/* restored/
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

`READ-ONLY` means: the service runs and gives receipts for the entries that it has, and it takes no
new ones. If it did, a new statement would get the place of the lost one, and the log would
contradict a receipt that somebody has.

The checkpoint shows the same, without the anchor file:

<!-- docs-test: stderr; exit 3 -->
```sh
scitt-server verify --data ./restored --checkpoint kept.txt
```

```text
scitt-server: the log has 5 entries, and a checkpoint that was given has 6: entries are lost
What to do: https://scitt-server.com/docs/errors/
```

**The way out is to get the lost entries back** from somebody who has them: the operator of a
[copy](@/docs/copies.md), or you, if you keep one.
[Get lost entries back](@/docs/restore.md) has the command. Nobody can
override this case.

Here the newer log is still there, so go back to it:

<!-- docs-test: stop; background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
log:         https://localhost:8443, 6 entries
…
```

It registers again. This statement is in the log already, so it gets a new receipt and no new entry:

```sh
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out later-again.receipt later.statement | jq .result
```

```text
"ok"
```

## If the anchor file is lost

Then nothing confirms that the log is the newest, and the service says
`READ-ONLY: there is no anchor file at ...`. If you are **sure** that nothing is missing, the
operator says so in three steps, with the service stopped:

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

The first command only makes the loss here. The log now has an entry about the override, for
everybody to see. If the log ever had more entries, it contradicts receipts that are out from now
on.

## What the anchor file does {#the-anchor-file}

It gets a line for each checkpoint: the size, the root and the time.

- One process has it for itself. A second service on a copied directory names the same file and
  does not start.
- If somebody else changes it, the service stops before it writes anything more.
- To move it, stop the service, move the file, and name the new place with `--anchor` at each
  start. If there is still a file at the first place, it is compared too.

Each start compares the log with it:

| The anchor file | Then the service |
|---|---|
| Ends with the newest checkpoint of the log | Works |
| Is one line behind, as after a crash | Adds the line and works. A copy that `backup` made registers nothing, until enough witnesses confirm it or the operator overrides |
| Knows more entries, or another tree | Gives receipts, registers nothing. **Nobody can override this** |
| Is missing, empty or further behind | Gives receipts, registers nothing, until enough witnesses confirm the log or the operator overrides |

A copy that `backup` made compares every entry before it answers, at each start until the log is
confirmed. That can take minutes for a long log.

## Witnesses find an old copy too

If the policy names [witnesses](@/docs/witnesses.md), each start asks them, for ten seconds
at most, what they know of the log. If one shows a checkpoint that this log signed and does
not have, nothing is registered, and the anchor file gets a line about it. **Nobody can
override this.** If the anchor file is lost, and enough witnesses for the quorum
show that the newest checkpoint is the last that they signed, the log goes on with a new one.
No override is needed then. With `quorum none` every witness with a URL has to show it.

A copy has the signatures of the witnesses from before the backup. If the policy has named others
since those, `/tlog/1/checkpoint` is 404 until enough of them have signed.

## What this does not find

A copy of the log that runs on another machine with an anchor file of its own. Both then
give the same places to different statements. Witnesses sign only one of the two. Without
witnesses, only two checkpoints of the same size with different roots show it.

## If it does not work

- `the private key of ... is missing`: the keys are not in the directory of the restored log. Copy
  them from your backup of the keys.
- `READ-ONLY: ... entries are lost`: [the backup is too old](#if-the-backup-is-too-old).
- `READ-ONLY: there is no anchor file`: [the anchor file is lost](#if-the-anchor-file-is-lost), or
  its disk is not mounted. Mount it and start again before you override anything.
- [`another process uses this directory`](@/docs/errors.md#in-use): the service still runs.

## Next

- [Keep a copy on another machine](@/docs/copies.md), which can give lost entries back.
- [Watch the service](@/docs/monitoring.md), so that you learn of `READ-ONLY` at once.
