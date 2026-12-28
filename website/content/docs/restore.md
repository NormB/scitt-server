+++
title = "Get lost entries back"
description = "A log lost entries, and somebody has a copy: how the operator takes them back, checked one by one."
weight = 30

[extra]
group = "how-to"
+++

You need this if the disk of a service broke and the backup is older than the log was. Such a log
gives receipts and registers nothing, because its
[anchor file](@/docs/glossary.md#anchor-file) or a [witness](@/docs/glossary.md#witness) knows
more entries than it has. Whoever keeps a [copy](@/docs/copies.md) can give them back.

If your backup has everything, [restore the backup](@/docs/backup.md) and you are done.

This page goes on from [keep a copy](@/docs/copies.md): `./log` is the log, and `./mirror` the copy.

## Take them from the copy

Stop the service. Here, lose the whole database:

<!-- docs-test: stop -->
```sh
mkdir lost
mv log/log.sqlite* lost/
scitt-server restore --data ./log --from ./mirror --url https://localhost:8443 \
  --checkpoint-key log/checkpoint-public-keys.txt
```

```text
the log has <number> entries, <number> of them restored
The anchor file ends with the same state: the log can go on.
```

`--from` also takes the address of a server that hands out the [files](@/docs/copies.md#hand-out-the-files)
of a copy. If you still have a database, and only the newest entries are missing, leave out `--url`.

You need the private keys of the log. They are in no copy, but in your
[backup of the keys](@/docs/backup.md#save-the-keys-once).

Check it, and start the service as always:

```sh
scitt-server verify --data ./log | head -n 1
```

```text
ok: https://localhost:8443, <number> entries
```

## What to know

- `restore` checks each entry and signs nothing.
- **It does not decide that the log is the newest.** The next start compares it with the
  anchor file and the witnesses as always.
- **Move a file `log.sqlite-wal` away together with the database**, and keep it: it can have
  entries of its own.
- While it runs, the disk needs room for the new entries twice.

## If it does not work

- **Exit status 3:** the anchor file or a witness knows more entries than the copy. What was found is
  kept. Run it again with another copy.
- **`/tlog/1/checkpoint` is 404 after the start:** with witnesses in the policy, that lasts until enough
  of them have signed again.
- **The anchor file is lost too:** ask the witnesses, and everybody with a copy, for their newest
  checkpoint, and give it with `--checkpoint`. Only then sign an
  [override](@/docs/backup.md#if-the-anchor-file-is-lost).

## Next

- [Backup and restore](@/docs/backup.md), so that you do not need this page again.
- [Ask witnesses](@/docs/witnesses.md): they also know how far your log was.
