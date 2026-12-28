+++
title = "Checkpoints and tiles"
description = "How everybody can read the log, follow it, and show that nothing in it was changed."
weight = 42

[extra]
group = "concepts"
+++

Everybody can check that nothing in a log was changed or taken out, without trusting its operator for that.
This page explains how: read it if you want to understand the checks, or to write a program that does them. To
use them, [keep a copy](@/docs/copies.md) is enough.

The log joins the hashes of all statements, two by two, until one hash is left, the *root*. If one statement
changes, the root changes. This is a Merkle tree, that of
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html) with SHA-256.

<figure class="tree">
<svg viewBox="0 0 360 250" role="img" aria-labelledby="tree-title">
<title id="tree-title">A tree of hashes over four statements. The path from one statement to the root is highlighted.</title>
<g class="edge"><path d="M45 190 90 125M225 190 270 125M315 190 270 125"/><path d="M270 125 180 60"/></g>
<g class="edge on"><path d="M135 190 90 125 180 60"/></g>
<g class="node">
<rect x="17" y="174" width="56" height="32" rx="6" class="given"/>
<rect x="197" y="174" width="56" height="32" rx="6"/>
<rect x="287" y="174" width="56" height="32" rx="6"/>
<rect x="242" y="109" width="56" height="32" rx="6" class="given"/>
<rect x="107" y="174" width="56" height="32" rx="6" class="on"/>
<rect x="62" y="109" width="56" height="32" rx="6" class="on"/>
<rect x="145" y="40" width="70" height="38" rx="6" class="root"/>
</g>
<text x="180" y="64" class="on-root">root</text>
<text x="135" y="230">yours</text>
<text x="45" y="195">hash</text>
<text x="270" y="130">hash</text>
</svg>
<figcaption>A receipt holds the signed root and the two hashes marked “hash”. With your statement, they lead to the root.</figcaption>
</figure>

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
curl -s --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint | cut -c 1-60
```

```text
localhost:8443/tlog/1
3
<root>

<dash> localhost:8443/tlog/1 <signature>
```

- The first three lines are the name, the size and the root.
- Then comes the signature with ML-DSA-44. A log made with
  `--classical-checkpoint-key` has a second line, for Ed25519.
- `/tlog/1/checkpoint/3` has the one of a size. Not every size has one: statements
  that come at the same time share a commit.
- The size of a receipt is always that of a checkpoint. So the checkpoint proves
  the place in the log, which the receipt alone only states.

**Keep a checkpoint** now and then, away from the server. Later it shows whether
the log still continues it:

```sh
curl -s --cacert tls/ca.pem https://localhost:8443/tlog/1/checkpoint > checkpoint.txt
scitt-server verify --data ./log --checkpoint checkpoint.txt | tail -n 1
```

```text
The log continues each of the 1 checkpoints given.
```

The exit status is 3 if entries are lost, and 4 if the log has another version.

With [witnesses](@/docs/witnesses.md) in the policy, `/tlog/1/checkpoint` is the newest
checkpoint that enough of them signed, and 404 before there is one.
`/tlog/1/checkpoint/newest` is the newest of all.

**Old checkpoints.** Each commit stores a checkpoint of about 3.4 KB, signed with
ML-DSA-44. This version keeps all of them. A later one may delete those that are older
than 30 days and have no cosignature of a witness. Receipts stay good, and the root of
every size can still be computed from the tiles. What is lost is the operator's signature
under that root: whoever may need it one day, to show what the operator signed, has to
keep a copy of the checkpoint.

## The whole log

| Address | Content |
|---|---|
| `/tlog/1/checkpoint` | The newest checkpoint, with witnesses the newest that enough of them signed |
| `/tlog/1/checkpoint/newest` | The newest of all |
| `/tlog/1/tile/...` | The tree as [tiles](https://c2sp.org/tlog-tiles) |
| `/tlog/1/statements/{n}` | Entries 256n to 256n+255, each with its time, as CBOR |
| `/entries/{id}/statement` | One statement |

Tiles and full bundles of statements never change, so any cache can keep them.
With these four, others can compute the tree again and repeat every decision of
the policy. `scitt-server follow` does that, and keeps a [copy](@/docs/copies.md).

## What an entry is

```text
entry = SHA-256(the signed statement)      its identifier, 64 hexadecimal digits
leaf  = SHA-256(0x00 || entry)             its place in the tree
```

The signed statement is hashed with an empty unprotected header. The policy of the log
names this rule as `entry_rule`. So whoever has a statement can compute its entry, before it is sent and without
asking anybody. The time of registration is **not** in the tree: it is in the
receipt, and it is what the clock of the service said.

## One log for everybody?

A checkpoint proves that the log grows from one state to the next. It does not
prove that everybody sees the same one: an operator could keep two. Two
checkpoints of the same size with different roots prove it, but somebody has to
compare them.

Independent witnesses are the answer: they sign a checkpoint only if it extends
the one that they saw before. A log [names its witnesses](@/docs/witnesses.md) in its
policy and sends them each new checkpoint, and a [proof](@/docs/proofs.md) shows their
signatures to whoever checks a statement. scitt-server can also
[be a witness](@/docs/witness.md) for other logs.

## Next

- [Keep a copy of a log](@/docs/copies.md): the command that does all these checks.
- [Prove what witnesses saw](@/docs/proofs.md).
