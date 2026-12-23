+++
title = "Checkpoints and tiles"
description = "How everybody can read the log, follow it, and show that nothing in it was changed."
weight = 32

[extra]
group = "concepts"
+++

The log is a Merkle tree over the statements, that of
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html) with SHA-256. Its root
changes with every entry, and depends on all of them.

| Thing | What it is | Who needs it |
|---|---|---|
| Receipt | The path from one statement to a signed root | Whoever checks that statement |
| Checkpoint | Size and root of the whole tree, signed | Whoever checks that the log only grows |
| Tile | 256 hashes of the tree in one file | Whoever computes the proofs |

## Checkpoints

Each commit gives one, in the format of
[C2SP](https://c2sp.org/tlog-checkpoint). With the service of
[your first statement](@/docs/first-statement.md):

```sh
curl -s http://127.0.0.1:8080/tlog/1/checkpoint | cut -c 1-60
```

```text
127.0.0.1:8080/tlog/1
3
<root>

<dash> 127.0.0.1:8080/tlog/1 <signature>
<dash> 127.0.0.1:8080/tlog/1 <signature>
```

- The first three lines are the name, the size and the root.
- Then comes a line for each signature: Ed25519, and ML-DSA-44 if the log has ML-DSA
  receipts.
- `/tlog/1/checkpoint/3` has the one of a size. Not every size has one: statements
  that come at the same time share a commit.
- The size of a receipt is always that of a checkpoint. So the checkpoint proves
  the place in the log, which the receipt alone only states.

**Keep a checkpoint** now and then, away from the server. Later it shows whether
the log still continues it:

```sh
curl -s http://127.0.0.1:8080/tlog/1/checkpoint > checkpoint.txt
scitt-server verify --data ./log --checkpoint checkpoint.txt | tail -n 1
```

```text
The log continues each of the 1 checkpoints given.
```

The exit status is 3 if entries are lost, and 4 if the log has another version.

## The whole log

| Address | Content |
|---|---|
| `/tlog/1/checkpoint` | The newest checkpoint |
| `/tlog/1/tile/...` | The tree as [tiles](https://c2sp.org/tlog-tiles) |
| `/tlog/1/statements/{n}` | Entries 256n to 256n+255, each with its time, as CBOR |
| `/entries/{id}/statement` | One statement |

Tiles and full bundles of statements never change, so any cache can keep them.
With these four, others can compute the tree again and repeat every decision of
the policy.

## What an entry is

```text
entry = SHA-256(the signed statement)      its identifier, 64 hexadecimal digits
leaf  = SHA-256(0x00 || entry)             its place in the tree
```

So whoever has a statement can compute its entry, before it is sent and without
asking anybody. The time of registration is **not** in the tree: it is in the
receipt, and it is what the clock of the service said.

## One log for everybody?

A checkpoint proves that the log grows from one state to the next. It does not
prove that everybody sees the same one: an operator could keep two. Two
checkpoints of the same size with different roots prove it, but somebody has to
compare them.

Independent witnesses are the answer: they sign a checkpoint only if it extends
the one that they saw before. They are in the
[design](@/docs/design.md) and not in this version.
