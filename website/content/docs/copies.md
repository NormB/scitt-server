+++
title = "Keep a copy of a log"
description = "Follow the log of somebody else, get a message when something is registered in your name, and search it offline."
weight = 30

[extra]
group = "how-to"
+++

Keep a copy if you depend on the log of somebody else. Each run checks every new entry and tells
you if the operator broke the rules, lost entries or shows two versions of the log. The copy also
tells you when somebody registers a statement in your name.

Everything in a log is public, so you need no account and no private key.

This page goes on from [ask witnesses](@/docs/witnesses.md). Any service that runs will do: the
commands use the one at `https://localhost:8443`.

## Make the copy

```sh
scitt-server follow --from https://localhost:8443 --ca tls/ca.pem --data ./mirror \
  --checkpoint-key log/checkpoint-public-keys.txt
```

`follow` brings the copy to the newest [checkpoint](@/docs/glossary.md#checkpoint), checks every entry
on the way, and ends. The next run asks only for what is new.

- **Get `checkpoint-public-keys.txt` from the operator another way than through the
  service.** Without `--checkpoint-key` the key comes from the log itself, and the result shows
  only that the log agrees with itself.
- `--ca` is for a certificate that the operator made. With one of a public authority, leave it out.

## Get a message

Run it every hour with `cron`, which sends you by mail what a command prints. This script prints
nothing while all is well. It also watches the name of an issuer:

```sh
cat > follow.sh <<'END'
#!/bin/sh
cd "$(dirname "$0")" || exit 1
said=$(scitt-server follow --from https://localhost:8443 --ca tls/ca.pem \
  --data ./mirror --checkpoint-key log/checkpoint-public-keys.txt \
  --watch-issuer https://issuer.example 2>&1)
status=$?
[ "$status" -eq 0 ] || printf 'follow ended with %s\n%s\n' "$status" "$said"
exit "$status"
END
chmod +x follow.sh
./follow.sh
```

The line for `crontab -e`, with your own directory:

```txt
17 * * * * /srv/scitt/follow.sh
```

| Status | Meaning | What to do |
|---|---|---|
| 0 | All is well | Nothing |
| 1 | An entry breaks the policy, the data does not fit the checkpoint, or the log cannot be read | Read the message. If it is about the network, wait for the next run |
| 3 | The log shows an older state than the copy has. It lost entries, or something on the way keeps old answers | Tell the operator, and keep the copy: it can [give the entries back](@/docs/restore.md) |
| 4 | `FORK`: the log signed two different trees | Do not trust the log any more. The copy keeps both checkpoints as evidence: publish them |
| 5 | There are new entries that you watch | If they are not yours, somebody else has your key. [Change it](@/docs/policy.md) |

## Watch your name

To see what such a message has in it, start with an empty copy: then all entries are new.

<!-- docs-test: exit 5 -->
```sh
scitt-server follow --from https://localhost:8443 --ca tls/ca.pem --data ./watched \
  --checkpoint-key log/checkpoint-public-keys.txt --watch-issuer https://new.example
```

```text
{"entry":"<entry>","issuer":"https://new.example","number":<number>,"subject":"urn:example:build:7","time":<time>}
```

`--watch-subject 'urn:example:*'` does the same for subjects.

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

Whether the log has something about a file:

```sh
scitt-server search --data ./mirror --file release.txt | jq -c '[.issuer, .subject]'
```

```text
["https://issuer.example","urn:example:release:2.1"]
["https://new.example","urn:example:build:7"]
```

`--digest sha-256:HEX`, `--issuer NAME` and `--entry ID` are there too, and an entry has to fit all options. On
standard error it says how new the copy is: what came later is not in the answer. An issuer
together with the beginning of a subject takes a while if that issuer has many entries.

Without a copy, [`scitt-client find`](@/docs/client.md#scitt-client-find) looks in the log over the network.

**A copy from 0.3.0** is converted by the first `follow` of 0.4, which says so. 0.3.0 cannot read it after that.

## Hand out the files

If the log has many readers, a web server can serve them in place of the service. `export` writes a
log or a copy as files, with the paths of the service:

```sh
scitt-server export --data ./mirror --out ./files
```

```text
./files has <number> entries. It holds nothing secret: any web server can serve it
```

A second run writes only what is new. Tell caches not to keep `checkpoint` and the last file in
`statements/`: they change with the log.

With [witnesses](@/docs/witnesses.md) in the policy, the export of a log ends with the checkpoint
that the service shows at `/tlog/1/checkpoint`, and fails while there is none. That of a
copy ends with the newest checkpoint of the copy.

## Check a log without keeping it

```sh
scitt-server verify --from ./files \
  --checkpoint-key log/checkpoint-public-keys.txt | head -n 1
```

```text
ok: <result>
```

`--from` takes the address of a service too, or a copy. It also says of what time the
newest checkpoint is, and whether the witnesses of the policy signed it. For more than a million
entries it needs 40 bytes of disk for each, in the directory of `TMPDIR` or in `/var/tmp`.

## Get lost entries back

If the log loses entries, your copy can [give them back](@/docs/restore.md) to the operator.

## If it does not work

- `UnknownIssuer`, `handshake failure` or no connection:
  [when something goes wrong](@/docs/errors.md).
- The key does not fit: `--checkpoint-key` takes `checkpoint-public-keys.txt`, and not the key for
  receipts.
- **The time of an entry is what the operator says.** It is not in the tree. Only a time that goes
  back, or one after the checkpoint, is found.

## Next

- [Be a witness](@/docs/witness.md): sign what you see, so that others can rely on it.
- [How the checks work](@/docs/checkpoints.md).
