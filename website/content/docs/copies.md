+++
title = "Copy, search and restore a log"
description = "Keep a copy of a log that checks every decision of its operator, see what is logged in your name, and give lost entries back."
weight = 29

[extra]
group = "how-to"
+++

Everything in a log is public. Whoever keeps a copy can check each decision of the operator,
find entries, and give the operator lost entries back. No command here needs an account or a
private key.

This page goes on from [ask witnesses](@/docs/witnesses.md): the service runs at
`https://localhost:8443`.

## Keep a copy

```sh
scitt-server follow --from https://localhost:8443 --ca tls/ca.pem --data ./mirror \
  --checkpoint-key log/checkpoint-public-keys.txt
```

`follow` brings the copy to the newest checkpoint, checks every entry on the way, and ends.
Run it again with a timer: it asks only for what is new, and goes on where it was if it was
killed.

- **Get `checkpoint-public-keys.txt` from the operator another way than through the
  service.** Without `--checkpoint-key` the key comes from the log itself, and the result shows
  only that the log agrees with itself.
- `--ca` is for the certificate that you made yourself.

| Exit status | Meaning |
|---|---|
| 0 | All is well |
| 1 | An entry breaks the policy, the data does not fit the checkpoint, or the log cannot be read |
| 3 | The log shows an older state than the copy has. It lost entries, or something on the way keeps old answers |
| 4 | `FORK`: the log signed two different trees. The copy keeps both checkpoints as evidence |
| 5 | There are entries that you watch |

## Watch your name

An issuer wants to know what is logged in its name, for example with a stolen key. Here the
copy starts again, so that all entries are new to it:

<!-- docs-test: exit 5 -->
```sh
scitt-server follow --from https://localhost:8443 --ca tls/ca.pem --data ./watched \
  --checkpoint-key log/checkpoint-public-keys.txt --watch-issuer https://new.example
```

```text
{"entry":"<entry>","issuer":"https://new.example","number":<number>,"subject":"urn:example:build:7","time":<time>}
```

`--watch-subject 'urn:example:*'` does the same for subjects. Exit status 5 is for your
timer: send yourself a message then.

## Search

`search` looks in the copy, without a network:

```sh
scitt-server search --data ./mirror --subject 'urn:example:release:*' | jq -r .subject
```

```text
urn:example:release:2.1
urn:example:release:2.2
urn:example:release:2.3
```

`--issuer NAME` and `--entry ID` are there too, and an entry has to fit all options. On
standard error it says how new the copy is: what came later is not in the answer. An issuer
together with the beginning of a subject takes a while if that issuer has many entries.

## Hand out the files

`export` writes a log or a copy as files, with the paths of the service:

```sh
scitt-server export --data ./mirror --out ./files
```

```text
./files has <number> entries. It holds nothing secret: any web server can serve it
```

With [witnesses](@/docs/witnesses.md) in the policy, the export of a log ends with the checkpoint
that the service shows at `/tlog/1/checkpoint`, and fails while there is none. That of a
copy ends with the newest checkpoint of the copy.

Any web server that serves the directory then serves the log. That takes the readers of a
large log away from the service that registers. A second run writes only what is new.
Tell caches not to keep `checkpoint` and the last file in `statements/`: they change with the
log.

## Check a log without keeping it

```sh
scitt-server verify --from ./files \
  --checkpoint-key log/checkpoint-public-keys.txt | head -n 1
```

```text
ok: <result>
```

`--from` takes the address of a service too, an export, or a copy. It also says of what time the
newest checkpoint is, and whether the witnesses of the policy signed it. For more than a million
entries it needs 40 bytes of disk for each, in the directory of `TMPDIR` or in `/var/tmp`.

## Get lost entries back

A log that lost entries gives receipts and registers nothing: its
[anchor file](@/docs/backup.md) or a witness knows more. Somebody with a copy can help. Stop
the service, and here lose the whole database:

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

If there is still a database that only lacks the newest entries, leave out `--url`.

- `restore` checks each entry and signs nothing. You need the private keys of the log, which
  are in no copy.
- **It does not decide that the log is the newest.** The next start compares it with the
  anchor file and the witnesses as always.
- **Move a file `log.sqlite-wal` away together with the database**, and keep it: it can have
  entries of its own.
- While it runs, the disk needs room for the new entries twice.
- If they know more entries than the copy, the exit status is 3. What was found is kept, and
  another copy can have the rest.
- With witnesses in the policy, `/tlog/1/checkpoint` can be 404 until enough of them have signed
  again.
- If the anchor file is lost too, ask the witnesses and everybody with a copy for their newest
  checkpoint, and give it with `--checkpoint`. Only then sign an
  [override](@/docs/backup.md#if-the-anchor-file-is-lost).

## What a copy does not show

**The time of an entry is what the operator says.** It is not in the tree. Only a time that
goes back, or one after the checkpoint, is found.
