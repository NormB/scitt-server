+++
title = "Many files in one entry"
description = "Register a whole hour of calls with one entry: make a list, sign it, prove one file to somebody, and delete one without harm to the others."
weight = 17

[extra]
group = "how-to"
+++

An entry stays in the log for ever. With one for each call or each file a log becomes large, and it shows
everybody when each of them was made. A **list** has a line for each file, and the log gets one entry for the
whole list. Each file is still checked alone, and each can be deleted.

It goes on from [your first statement](@/docs/first-statement.md): the service runs, and you are in the
same directory. The commands `list` are there from version 0.5 of `scitt-client` on.

## Make a list

Three small files stand for three calls:

```sh
for n in 1 2 3; do echo "stands for call $n" > call-$n.vcon; done
scitt-client list make --out calls.list call-1.vcon call-2.vcon call-3.vcon | jq .lines
```

```text
3
```

`calls.list` is a text. Each line has a random number, the digest of the file and its name. **Keep it, and keep
it private.** Nobody can make it again, and without it there are no new proofs.

**The name is the last part of what you write,** `1.vcon` for `calls/anna/1.vcon`: a directory can have the name of
a person, and the name is in the proof that you give away. `--keep-paths` takes all of it, for files that have
the same last part.

If there are many files, let another program name them, one on each line:
`find calls -name '*.vcon' | scitt-client list make --files-from - --out calls.list`.

## Sign and register it

```sh
scitt-client list sign --list calls.list --series urn:example:calls --number 1 \
  --key issuer.pem --issuer https://issuer.example --out calls.statement >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out calls.receipt calls.statement >/dev/null
scitt-client attach --statement calls.statement --receipt calls.receipt \
  --out calls.scitt 2>/dev/null | jq .added
```

```text
1
```

The log now has the name of the series, the number, the time and one digest. It has no name of a file, no
digest of a file, and not even how many there are.

- **The name of the series** is the same for all its lists. Everybody can read it, so it
  [says nothing about a person](@/docs/personal-data.md#what-to-keep-out).
- **The number** is 1 for the first list, then 2, and so on. Never sign two lists with one number: no command
  stops you. If you are not sure, ask the log:
  `scitt-client find --url https://localhost:8443 --ca tls/ca.pem --all --subject urn:example:calls/1`.
- **Each program that writes lists** has a series of its own. Two that share one would take the same number.
- **If the answer of the service is lost,** send the same `calls.statement` again, and do not sign the list a
  second time. The same bytes are the same entry.

## With a timer

From version 0.6 of `scitt-client` on, one command does all of this, and counts the lists. It keeps them in a
directory of their own:

<!-- docs-test: skip from version 0.6 on -->
```sh
scitt-client list close --directory calls --series urn:example:pbx-1 \
  --key issuer.pem --issuer https://issuer.example \
  --url https://localhost:8443 --ca tls/ca.pem --service-key log/receipt-public-key.pem \
  call-1.vcon call-2.vcon call-3.vcon | jq -c '[.closed, .registered, .waiting]'
```

```text
[1,[1],[]]
```

The directory has `1.list`, `1.statement` and `1.scitt`, the statement with its receipt, for the commands below.
The next run makes list 2.

- **If `closed` has a number, these files are in that list, whatever the exit status is.** Do not give them to the
  next run again. If `closed` is `null`, they are in no list.
- **If the service is away,** the list is closed all the same, and its number is in `waiting`. The next run sends
  it. To send without a new list, leave the files out.
- **An hour without a call:** `--files-from /dev/null` closes an empty list, so that nobody has to ask where it is.
- **After a restore** it says `restored` and makes no list: the log can have newer ones, and a number must not be
  signed twice. Look for the last one with `scitt-client find`, and give the one after it with `--next-number`, once.
  It sees this if files were copied back, but not if the image of a whole disk was.
- Keep the directory as you keep the lists: without it there are no new proofs.

## Prove one file

Somebody asks for the second call. Write the proof, and give it away together with the file:

```sh
scitt-client list prove --list calls.list --statement calls.scitt \
  --out call-2.proof call-2.vcon | jq -c '[.line, .lines, .receipts]'
```

```text
[2,3,1]
```

Whoever gets the two files needs your public key and that of the service, and no network:

```sh
scitt-client verify --list-proof call-2.proof --file call-2.vcon \
  --issuer-key issuer.pem.pub --service-key log/receipt-public-key.pem \
  | jq -c '.result, [.list.series, .list.number, .list.line]'
```

```text
"ok"
["urn:example:calls",1,2]
```

The proof says nothing about the other files, but it tells its reader how many lines the list has, and which of
them is this one. A list without a receipt is not enough: `verify` ends with status 4 and `not-registered` then.

**What it does not show:** that the list has every call. Whoever signs a list can leave one out.

## Delete one file

The file goes, its proof goes, and its line goes. The proofs of the others stay good, also those that you
gave away:

```sh
scitt-client list prove --list calls.list --statement calls.scitt --out call-3.proof call-3.vcon >/dev/null
rm call-2.vcon call-2.proof
scitt-client list remove --list calls.list call-2.vcon 2>/dev/null | jq .removed
scitt-client verify --list-proof call-3.proof --file call-3.vcon \
  --issuer-key issuer.pem.pub --service-key log/receipt-public-key.pem | jq .result
```

```text
1
"ok"
```

In place of the line there is `removed` and a hash. The random number is gone, so nobody can find out by trying
what it was about. But:

- **It is gone only when every copy is gone:** in backups, in snapshots of the disk, and in proofs that you gave
  away. Until then the hash can be [personal data](@/docs/personal-data.md). A disk can keep the blocks of the
  old list for a while, as with every file that you delete.
- **`removed` proves no deletion.** Nobody signs that line, and a list can have one from the start.

Several names in one command are removed together, or none of them if one is not there. Other users of the machine
can see a command line, and the shell keeps it. `--names-from -` reads the names from standard input, one on
each line.

## Find a missing list

Keep the statements. Whoever has those of a series can look for gaps:

```sh
scitt-client list make --out next.list call-1.vcon >/dev/null
scitt-client list sign --list next.list --series urn:example:calls --number 3 \
  --key issuer.pem --issuer https://issuer.example --out next.statement >/dev/null
```

<!-- docs-test: exit 4 -->
```sh
scitt-client list check --issuer-key issuer.pem.pub calls.scitt next.statement 2>/dev/null | jq -c '[.error, .missing]'
```

```text
["list-missing",[[2,2]]]
```

It also finds two different lists with one number (`list-twice`). It cannot see that the **newest** list is
missing: nothing says that there should be one. If you sign one each hour, whoever relies on them has to look
whether the last one is there, for example with [`scitt-client find`](@/docs/client.md#scitt-client-find). So sign
a list for an hour without a call, too: `list make --files-from /dev/null` makes an empty one.

## Keep it for years

A list is as good as its statement and its receipt. Before a key ends or its algorithm is no longer trusted,
register the statement again: [keep it](@/docs/keep.md) shows how.

A proof can also be checked without any program of ours, up to the digest that was signed.
[check-proof.sh](https://github.com/NormB/scitt-server/blob/main/docs/lists/check-proof.sh) does it with
`sha256sum`, `xxd` and `jq`, and its comments say each step. The form is in the
[specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md#24-many-files-in-one-statement).

## If it does not work

| Word | What to do |
|---|---|
| `exists`, with a name that ends in `.new` | A command was interrupted, or another one is at work on this list. If none is, delete that file |
| `file`, "changed while it was read" | Somebody still writes the file. List it when it is done |
| `name` | The list has no such file. Without `--keep-paths` the name is the last part only: `1.vcon` for `calls/1.vcon` |
| `proof` | The statement is about another list |
| `busy` | Another `list close` is at work in this directory. Wait until it ends |
| `restored` | The directory was copied or restored. [With a timer](#with-a-timer) says what to do |

All words are in [errors](@/docs/errors.md#by-exit-status-of-scitt-client).

## Next

- [Captures and vCons](@/docs/captures.md): one entry for one call.
- [Personal data and the law](@/docs/personal-data.md): what must not go into a log.
- [Prove it with witnesses](@/docs/proofs.md): that the log shows everybody the same.
