+++
title = "Glossary"
description = "The words of these pages, each in two or three plain sentences."
weight = 14

[extra]
group = "start"
+++

These pages use some words from standards and some of our own. Each is explained here once. You do
not have to read this page from top to bottom: the other pages link to it.

## The idea

### Statement

A short signed message about a file, for example: "I, `https://issuer.example`, sign that
version 2.1 is the file with this digest". It is a file of about 3.5 KB. The file that it is about
is not in it.

### Digest

A fingerprint of a file, also called a hash: 64 characters that `sha256sum` computes. The same
content always gives the same digest, and any change gives another one. Nobody can get the file back from
its digest. But whoever guesses the content can check the guess, so a digest does not hide a
telephone number.

### Issuer

Whoever signs a statement: a person, a company or a build system. In a statement it is a name,
such as `https://issuer.example`. The operator of a log decides which issuers may register, and
with which keys.

### Subject

What a statement is about, as a name that the issuer chooses, such as `urn:example:release:2.1`. A `urn:` is
a name in the form of an address that leads nowhere, and `example` stands for your own word.
Several statements can have the same subject.

### Service

The program that keeps a log and answers over HTTPS, here `scitt-server`. The standards call it a
*transparency service*.

### Log

The list of all registered statements, in the order in which they came. The service only adds to
it. A change or a removal in the middle can be found, because every [checkpoint](#checkpoint)
depends on all entries before it.

### Entry

One line of the log: a registered statement. Its name is a digest of the statement, 64 characters
long, so you can compute it before you send anything.

### Register

Send a statement to a service, which checks it, writes it into its log and gives back a receipt.
It cannot be undone.

### Receipt

The proof that a statement is in a log, signed by the service. It is a file of about 4 KB. With the public
key of the service, anyone can check it without a network. It does not prove that the
statement is true.

### Operator

Whoever runs a service. The operator decides who may register, and does not have to be an issuer.

### SCITT

*Supply Chain Integrity, Transparency and Trust*: the name of the standards that these programs
follow. [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) describes the idea. Programs of
different makers can work together because of them.

## Keys

### Key pair

Two files that belong together. With the *private key* you sign, and it stays with you. With the
*public key* everybody can check what you signed, and you give it away. Our tools add `.pub` to
the name of the public one.

### Thumbprint

A digest of a public key, short enough to compare by eye or on the telephone. Two keys with the
same thumbprint are the same key.

### Receipt key

The key with which the service signs receipts. Its public half, `receipt-public-key.pem`, is what
you give to those who check them.

### Operator key

The key with which the operator signs a change of the rules, such as a new issuer. It does not
belong on the server: whoever steals it could change who may register.

### Certificate

A public key with a name, signed by an authority that others trust. A web server shows one to
prove who it is. Issuers can have one too, see
[allow a certificate authority](@/docs/issuer-certificates.md).

### Certificate authority

Whoever signs certificates, for example Let's Encrypt. `scitt-server cert create` makes one of
your own, for a try. Its file is `ca.pem`, and only a client that has this file trusts it.

### Post-quantum

Said of algorithms that are meant to resist quantum computers. Today's computers cannot break the
older ones either. But a log is checked for years, and traffic can be recorded now and read later.
So the programs require post-quantum algorithms, unless you allow others by name.
[Post-quantum](@/docs/post-quantum.md) has the reasons.

### ML-DSA

The post-quantum algorithm for signatures, a standard of NIST (FIPS 204). The number behind the
name is the size: `ml-dsa-65` is the usual one here, and `ml-dsa-87` is larger.

### ML-KEM

The post-quantum algorithm with which client and server agree on a key for their connection, a
standard of NIST (FIPS 203). OpenSSL has it from version 3.5 on.

### Classical

Said of algorithms that are not post-quantum, such as ECDSA, Ed25519 and RSA.

## How the log is kept honest

### Policy

The rules of a log: which issuers may register, and with which keys. The operator signs it, and it
is an entry of the log itself. So everybody can see who changed what.

### Merkle tree

The way in which the log computes one digest over all its entries: pairs of digests are hashed
together, again and again, until one is left. That last one is the *root*. A receipt needs only a
few digests of the tree, and not the whole log, to show that a statement is in it.

### Checkpoint

The size and the root of the whole log at one moment, signed by the service. Whoever keeps an old
checkpoint can later find out whether the log still has everything that it had then.

### Tile

A file with 256 digests of the tree. Programs that check the whole log fetch tiles.

### Fork

Two versions of one log that contradict each other. An operator could show one to you and another
one to somebody else.

### Witness

Somebody else, independent of the operator, who signs the checkpoints of a log. A witness never signs two
versions of one log. So its signature shows that you see the same log as others.
[Ask witnesses](@/docs/witnesses.md) shows how a log gets them.

### Quorum

How many witnesses have to sign before a checkpoint counts, for example two of three.

### Proof

One file with a statement, its place in the log and the signatures of witnesses. It shows more than a
receipt: also that others saw this log. See [prove what witnesses saw](@/docs/proofs.md).

### Anchor file

A file outside the log that knows its newest state. If somebody starts the service from an
old backup, the anchor file shows it, and the service then registers nothing.

### Copy

The log of an operator, kept by somebody else who checks every entry of it. See
[keep a copy](@/docs/copies.md). A *backup* is made by the operator, to go on after a
broken disk.

### Withdrawn key

A key that was stolen, or may have been. The operator says so in the log, and receipts under this
key prove nothing from then on.

## Names of formats and standards

### PEM

A text form for keys and certificates. It begins with `-----BEGIN`.

### COSE

The binary form in which statements and receipts are signed
([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)). It does the same as a JSON Web
Signature (JWS), but in *CBOR*, a compact binary form of JSON. `scitt-client inspect` shows such a
file as JSON.

### SCRAPI

The standard for the HTTP addresses of a service, such as `POST /entries`:
[RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html), the *SCITT Reference APIs*. The
[HTTP interface](@/docs/http-api.md) lists them.

### C2SP

A group that writes open formats for logs. The checkpoints, the tiles and the witnesses here use
[its formats](https://c2sp.org/).

### MCP

The *Model Context Protocol*, with which a program gives tools to an AI agent. `scitt-client mcp`
speaks it, see [connect an AI agent](@/docs/agents.md).

### KMS and HSM

A *key management service* and a *hardware security module* keep a private key and sign with it,
and never give it out. See [keep a key in a device](@/docs/signers.md).

## Next

- [Get started](@/docs/getting-started.md): see most of these things work, on your machine.
- [Specification](@/docs/spec.md): the exact rules, for those who write programs.
