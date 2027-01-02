+++
title = "Client"
description = "Every command, option and exit status of scitt-client, and what it does on the network."
weight = 52

[extra]
group = "reference"
+++

`scitt-client` signs statements about files, registers them and checks receipts. Look here for an
option or an exit status. To learn it, [get started](@/docs/getting-started.md) is better.

| You want to | Command |
|---|---|
| Make your key | [`keygen`](#scitt-client-keygen) |
| Sign a statement about a file | [`sign`](#scitt-client-sign) |
| Register it and get a receipt | [`register`](#scitt-client-register) |
| Get a lost receipt again, or an entry by its name | [`fetch-entry`](#scitt-client-fetch-entry) |
| Find statements about a file, or of an issuer | [`find`](#scitt-client-find), or [`scitt-server search`](@/docs/copies.md#search) in a copy |
| Check a file, its statement and its receipt | [`verify`](#scitt-client-verify) |
| See what is in a file | [`inspect`](#scitt-client-inspect) |
| Get the keys of a service | [`fetch-keys`](#scitt-client-fetch-keys) |
| Hand out one file with everything | [`attach`](#scitt-client-attach) |
| Prove it with [witnesses](@/docs/proofs.md) | [`fetch-proof`](#scitt-client-fetch-proof), [`fetch-witness-policy`](#scitt-client-fetch-witness-policy) |
| Give an AI agent these tools | [`mcp`](#scitt-client-mcp) |

It works with any service that follows
[RFC 10103](https://www.rfc-editor.org/rfc/rfc10103.html), not only with
scitt-server. The examples go on from [your first statement](@/docs/first-statement.md): the service
runs. A test runs them, and compares the tables with `scitt-client <command> --help`.

## In a script

Every command prints one JSON object, unless you give `--text`. `result` is `ok` or `error`. An error also has `error`, a word
for programs, `message`, a sentence that goes to standard error too, and `help`, the address of what to
do. In a terminal that address is also a line after the sentence. Warnings are in `warnings`.
The [exit status](#exit-status) says the same as a number, so a script needs no JSON to decide:

```sh
echo "some notes" > notes.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:notes:1 --out notes.statement notes.txt >/dev/null
if scitt-client verify --statement notes.statement --issuer-key issuer.pem.pub \
     --file notes.txt > result.json; then
  echo "good, signed by $(jq -r .issuer result.json)"
else
  jq -r .message result.json
fi
```

```text
good, signed by https://issuer.example
```

No command writes over a file. What is weaker than the default, such as a classical key, is an option
that says so.

## scitt-client keygen

Makes a key pair: the private key in the file, for its owner only and not
encrypted, and the public key beside it with `.pub` added.

| Option | Default | Meaning |
|---|---|---|
| `--algorithm` | `ml-dsa-65` | `ml-dsa-65` or `ml-dsa-87`, which are [post-quantum](@/docs/post-quantum.md), or `es256`, with a warning |
| `--out` | Required | The file for the private key |

```sh
scitt-client keygen --out second.pem | jq -c '[.private_key, .public_key, .key.type]'
```

```text
["second.pem","second.pem.pub","ml-dsa-65"]
```

## scitt-client sign

Signs a statement about a file. Only its digest is in the statement, and nothing
is sent.

| Option | Default | Meaning |
|---|---|---|
| `--key` | This or `--signer-command` is needed | The file with the issuer's private key |
| `--signer-command` | None | Get the signature from this program: for a [key in a device](@/docs/signers.md) |
| `--public-key` | None | The public key of `--signer-command`. Every signature is checked with it |
| `--signer-timeout` | `60` | The longest time for `--signer-command`, in seconds |
| `--issuer` | Required | Who makes the statement, for example a URL of yours. Public for ever |
| `--subject` | Required | What it is about, for example `urn:example:release:2.1`. Public for ever |
| `--allow-personal-subject` | Off | Take a subject that looks like a telephone number, an [email address or a SIP address](@/docs/personal-data.md#what-to-keep-out). It is public for ever, too |
| `--hash` | `sha-256` | `sha-256`, `sha-384` or `sha-512` |
| `--digest` | None | The digest in place of a file, such as `sha-256:HEX`. Nobody compares it with anything |
| `--certificates` | None | Your [certificate](@/docs/issuer-certificates.md) and those between it and the root, in one file. All are public for ever |
| `--content-type` | None | The media type of the file |
| `--out` | Required | The file for the statement |

```sh
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:notes:1 --content-type text/plain --hash sha-512 \
  --out more.statement notes.txt | jq -c '[.statement, .digest.algorithm]'
```

```text
["more.statement","sha-512"]
```

## scitt-client fetch-keys

Fetches the public keys of a service, for a first look, and its signed statement about
them. **They are not checked**: compare the thumbprint with one that you got another
way.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service, for example `https://log.example` |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--require-post-quantum-certificate` | Off | Send nothing to a service without a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http` | Off | Allow an `http` URL, for a service on this machine only, such as one behind a proxy |
| `--out` | Required | The file for the keys, without those that were withdrawn. The signed statement goes into a second file, with `.keys-statement` added to the name |
| `--known-statement` | None | A statement about the keys that you have from before. An older one, or one that contradicts it, is refused |

```sh
scitt-client fetch-keys --url https://localhost:8443 --ca tls/ca.pem --out fetched.pem | jq .checked
```

```text
false
```

A service can withdraw a key that was stolen. So fetch the statement again from time to
time, and give it to `verify`:
[change the keys](@/docs/change-keys.md#what-users-of-the-service-do) shows it.

## scitt-client register

Registers a statement, checks the receipt, and only then saves it.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--require-post-quantum-certificate` | Off | Send nothing to a service without a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http` | Off | Allow an `http` URL, for a service on this machine only, such as one behind a proxy |
| `--service-key` | Required | The public key of the service, or several in one file |
| `--service-name` | None | Require that the receipt names this service |
| `--keys-statement` | None | The signed statement of the service about its keys, which `fetch-keys` saves. A receipt under a key that it calls withdrawn proves nothing |
| `--operator-key` | None | The public key of the operator, to check who signed that statement. Without it, `active` and `retired` are only the word of the service |
| `--known-statement` | None | A statement about the keys that you have from before. An older one, or one that contradicts it, is refused |
| `--timeout` | `60` | The longest time for all requests together, in seconds |
| `--resume` | None | Send nothing, and fetch the receipt from the location that an earlier run printed |
| `--algorithm` | None | With `--resume`: ask for a receipt under this algorithm, of a service that has several keys |
| `--allow-classical-receipt` | Off | Take a receipt that is not signed with ML-DSA. Without it, nothing is sent unless `--service-key` has a key for ML-DSA |
| `--text` | Off | Print a few lines for people in place of JSON. A script should read the JSON |
| `--out` | Required | The file for the receipt |

A statement that is in the log already gets no second entry, so this does no harm twice:

```sh
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out again.receipt release.statement |
  jq -r .location
```

```text
https://localhost:8443/entries/<entry>
```

To fetch a lost receipt and send nothing, [`fetch-entry`](#scitt-client-fetch-entry) is easier. `--resume` is for
the location that an earlier run printed, and for services that give out no statements. For a statement without
receipts in it, `sha256sum` prints the name of the entry at a scitt-server:

```sh
entry=$(sha256sum release.statement | cut -d ' ' -f 1)
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --resume "/entries/$entry" \
  --out resumed.receipt release.statement | jq .result
```

```text
"ok"
```

## scitt-client fetch-entry

Gets an entry of the log with a new receipt, checks the receipt, and saves both in one file. Use it if you lost
a receipt, or if somebody gave you the name of an entry. The signature of the issuer is not checked:
[`verify`](#scitt-client-verify) does that.

The name comes at the end of the command. It is the `entry` that the other commands print.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--require-post-quantum-certificate` | Off | Send nothing to a service without a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http` | Off | Allow an `http` URL, for a service on this machine only, such as one behind a proxy |
| `--service-key` | Required | The public key of the service, or several in one file |
| `--service-name` | None | Require that the receipt names this service |
| `--keys-statement` | None | As for `register` |
| `--operator-key` | None | As for `register` |
| `--known-statement` | None | As for `register` |
| `--timeout` | `60` | The longest time for all requests together, in seconds |
| `--algorithm` | None | Ask for a receipt under this algorithm, of a service that has several keys |
| `--allow-classical-receipt` | Off | Take a receipt that is not signed with ML-DSA |
| `--statement` | None | A statement that you have, in place of the name. The receipts in it stay in the new file |
| `--text` | Off | Print a few lines for people in place of JSON. A script should read the JSON |
| `--out` | Required | The file for the statement with its receipt |

```sh
entry=$(scitt-client inspect release.statement | jq -r .entry)
scitt-client fetch-entry --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out entry.scitt "$entry" |
  jq -c '[.statement, .issuer, .subject]'
```

```text
["entry.scitt","https://issuer.example","urn:example:release:2.1"]
```

A service that is not scitt-server perhaps gives out no statements. If you have the statement, `register --resume`
gets the receipt there.

## scitt-client find

Looks in the log of a scitt-server for an issuer, a subject or a file. **Nothing that it finds is checked**:
`fetch-entry` gets an entry with a receipt that is.

The search is on your machine: `find` reads the public files of the log, and the service does not learn
what you look for.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--require-post-quantum-certificate` | Off | Send nothing to a service without a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http` | Off | Allow an `http` URL, for a service on this machine only, such as one behind a proxy |
| `--issuer` | One of these four is needed | Entries of this issuer, by its exact name |
| `--subject` | | Entries about this subject. With `*` at its end it stands for all that begin so |
| `--file` | | Entries about this file. Only its digest is compared |
| `--digest` | | Entries about what has this digest, in place of the file, such as `sha-256:HEX` |
| `--limit` | `20` | The most entries to show, the newest first |
| `--newest` | `4096` | How many entries to read, from the newest back. That is about 15 MB with ML-DSA-65 |
| `--all` | Off | Read the whole log |
| `--before` | None | Begin before the entry with this number, to go on after an earlier search |
| `--since` | None | `next_since` of an earlier run, or 0. Read only the entries from there on, to see [what is new](#what-is-new). From version 0.5 on |
| `--text` | Off | Print a few lines for people in place of JSON. A script should read the JSON |

```sh
scitt-client find --text --url https://localhost:8443 --ca tls/ca.pem --file release.txt
```

```text
1 match in all <number> entries. Nothing was checked: fetch-entry and verify do it.
<time>  <entry>  https://issuer.example  urn:example:release:2.1
```

An entry has to fit all options that you give. If nothing fits, the exit status is 10. The word is `no-match` if the
whole log was read, and else `not-all-read`. **Neither proves that there is no such entry**: a service can leave
entries out. To search often, or in a long log, [keep a copy](@/docs/copies.md).

### What is new under your name {#what-is-new}

Whoever has your key can sign in your name, and the log shows it. Look for that with a timer. The first run
takes 0, and each later one `next_since` of the run before:

```sh
scitt-client find --url https://localhost:8443 --ca tls/ca.pem \
  --issuer https://issuer.example --since 0 > seen.json
jq '.matches | length > 0' seen.json
```

```text
true
```

<!-- docs-test: exit 10 -->
```sh
scitt-client find --url https://localhost:8443 --ca tls/ca.pem \
  --issuer https://issuer.example --since "$(jq -r .next_since seen.json)" 2>/dev/null | jq .error
```

```text
"nothing-new"
```

- **0:** there are new entries. Did you make each of them? If not, [your key is not only yours](@/docs/keys.md#if-a-key-is-stolen).
- **10, `nothing-new`:** keep the new `next_since` all the same.
- **4, `older-log`:** the log has fewer entries than before. [Entries are lost](@/docs/errors.md#status-4), or it is
  another log. With `other-log` it has as many, and they are not the same as before.

`next_since` is the number of entries, a colon and the root of the log, which the next run compares. It moves on
only when one run read and showed all new entries, so none is missed. With more than 20 that fit, give a higher
`--limit`, or go on with `--before` and the same `--since`. After that, the number for the next run is
`newest` of the first one. The root is compared with what the service says itself: that finds an older log that
grew again, and no service that lies.

## scitt-client fetch-proof

Fetches the [proof](@/docs/proofs.md) that a statement is in the log and that witnesses signed
the log, checks it, and saves it with the statement in one file.

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--require-post-quantum-certificate` | Off | Send nothing to a service without a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http` | Off | Allow an `http` URL, for a service on this machine only, such as one behind a proxy |
| `--statement` | Required | The statement. It goes into the file with its receipts |
| `--witness-policy` | Required | The log and the witnesses that you trust, and how many are enough: a file in the format [tlog-policy](https://c2sp.org/tlog-policy) |
| `--out` | Required | The file for the proof |

## scitt-client fetch-witness-policy

Makes a witness policy of what the log says of itself. **The log chose these witnesses, not
you.**

| Option | Default | Meaning |
|---|---|---|
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--require-post-quantum-certificate` | Off | Send nothing to a service without a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http` | Off | Allow an `http` URL, for a service on this machine only, such as one behind a proxy |
| `--operator-key` | None | The public key of the operator, to check who signed the policy |
| `--known-policy` | None | A signed policy of this log that you have from before. An older one, or one that contradicts it, is refused |
| `--out` | Required | The file for the witness policy. The signed policy goes into a second file, with `.policy-statement` added to the name |

## scitt-client verify

Checks a statement, its file and its [receipts](@/docs/receipts.md), without a network. It
prints what is proven and what is not.

| Option | Default | Meaning |
|---|---|---|
| `--statement` | Required without `--proof` or `--list-proof` | The statement |
| `--list-proof` | None | The proof that the file is in a [list of files](@/docs/lists.md). The statement is in it |
| `--issuer-key` | This or `--issuer-root` is needed | The public key of the issuer |
| `--issuer-root` | None | The [certificate](@/docs/issuer-certificates.md) under which the one in the statement has to be, or several in one file |
| `--issuer-purpose` | Code signing | Require a certificate for this purpose, an object identifier. Can be repeated: one is enough |
| `--file` | None | The file that the statement is about |
| `--digest` | None | The digest that the statement has to be about, in place of the file |
| `--subject` | None | The subject that the statement has to have, letter for letter, such as the name and version that you wanted. An old statement is a good one too, so without this option nothing tells them apart |
| `--receipt` | None | A receipt that is not in the statement. Can be repeated |
| `--service-key` | None | The public keys of a service in one file. Once for each service |
| `--service-name` | None | Require that the receipts of the service name it like this. With several services once for each, in the order of their keys |
| `--require-receipts` | 1 if there is a `--service-key` | How many services have to have registered the statement |
| `--keys-statement` | None | The signed statement of a service about its keys, which `fetch-keys` saves. A receipt under a key that it calls withdrawn proves nothing |
| `--operator-key` | None | The public key of the operator, to check who signed that statement. Without it, `active` and `retired` are only the word of the service |
| `--known-statement` | None | A statement about the keys that you have from before. An older one, or one that contradicts it, is refused |
| `--proof` | None | The file of `fetch-proof`: that the statement is in the log, in a state that [witnesses](@/docs/proofs.md) signed |
| `--witness-policy` | None | As for `fetch-proof` |
| `--allow-classical-signatures` | Off | Let signatures count that are not ML-DSA, of the issuer and of services |
| `--allow-nonconforming` | Off | Take a statement that breaks a rule of RFC 9943. The output names the rule |
| `--require-post-quantum` | Off | Does nothing: this is the default now |
| `--text` | Off | Print a few lines for people in place of JSON. A script should read the JSON |

A statement with its receipt, and what is proven:

```sh
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --receipt release.receipt --service-key log/receipt-public-key.pem |
  jq -r '.proven[].text'
```

```text
The holder of the issuer key that you gave signed this statement.
The holder of the service key that you gave signed a log with this statement in it.
```

`not_proven` is the other half: [the receipt](@/docs/first-statement.md#the-receipt) explains it.

The key comes from you, also if a statement names one itself. In the output, `receipts`
has one object for each receipt, with its `result`:
[one file with its receipts](@/docs/receipts.md#what-each-receipt-shows).

## scitt-client attach

Puts receipts into a statement, so that one file has all of it. It checks nothing.

| Option | Default | Meaning |
|---|---|---|
| `--statement` | Required | The statement. The receipts that it has stay in it |
| `--receipt` | Required | A receipt. Can be repeated |
| `--out` | Required | The file for the statement with its receipts |

```sh
scitt-client attach --statement release.statement --receipt release.receipt \
  --out whole.scitt | jq .result
```

```text
"ok"
```

## scitt-client list make

Makes a list of files, each with its digest and a random number, for its owner only. The files are named after the
options; the name in the list is the last part of what you write. [Many files in one entry](@/docs/lists.md) shows all commands
`list` together. From version 0.5 on.

| Option | Default | Meaning |
|---|---|---|
| `--files-from` | None | Read more names of files from here, one on each line. `-` is standard input |
| `--keep-paths` | Off | Take the names with their directories. They get into the list and into each proof |
| `--out` | Required | The file for the list. It is there when all of it is written, or not at all |

## scitt-client list sign

Signs a statement about a whole list. Nothing of a file or its name is in it.

| Option | Default | Meaning |
|---|---|---|
| `--key` | This or `--signer-command` is needed | The file with the issuer's private key |
| `--signer-command` | None | Get the signature from this program: for a [key in a device](@/docs/signers.md) |
| `--public-key` | None | The public key of `--signer-command`. Every signature is checked with it |
| `--signer-timeout` | `60` | The longest time for `--signer-command`, in seconds |
| `--list` | Required | The list |
| `--issuer` | Required | Who makes the statement, for example a URL of yours. Public for ever |
| `--series` | Required | The name of the series, the same for all its lists. Public for ever |
| `--number` | Required | The number of this list in the series, from 1 on. Never sign two lists with one. Public for ever |
| `--allow-personal-subject` | Off | Take a series that looks like a telephone number, an email address or a SIP address |
| `--certificates` | None | Your [certificate](@/docs/issuer-certificates.md) and those between it and the root, in one file. All are public for ever |
| `--out` | Required | The file for the statement |

## scitt-client list prove

Writes the proof for one file of a list, named after the options. [`verify --list-proof`](#scitt-client-verify)
checks it.

| Option | Default | Meaning |
|---|---|---|
| `--list` | Required | The list |
| `--statement` | Required | The statement about the list, with its receipts in it, as [`attach`](#scitt-client-attach) writes it |
| `--out` | Required | The file for the proof. It has the name of the file in it |
| `--names-from` | None | Read the name from here, one line, in place of the command line. `-` is standard input |

## scitt-client list remove

Removes files from a list, named after the options: all of them, or none if one is not there. The proofs of the
others stay good. It prints how many lines it removed, and no name.

| Option | Default | Meaning |
|---|---|---|
| `--list` | Required | The list. It is replaced in one step |
| `--names-from` | None | Read more names from here, one on each line. `-` is standard input. Other users of the machine can see what is on the command line |

## scitt-client list check

Looks at the statements about the lists of one series, named after the options: whether one is missing between
them, and whether two lists have one number. It checks no receipts.

| Option | Default | Meaning |
|---|---|---|
| `--issuer-key` | Required | The public key of the issuer, or several in one file if it changed |
| `--allow-classical-signatures` | Off | Let signatures count that are not [post-quantum](@/docs/post-quantum.md) |

## scitt-client list close

Makes, signs and registers the next list of a series, for a timer. The files are named after the options. Without
files it only sends the lists that wait. [With a timer](@/docs/lists.md#with-a-timer) shows it. From version 0.6 on.

| Option | Default | Meaning |
|---|---|---|
| `--key` | This or `--signer-command` is needed | The file with the issuer's private key |
| `--signer-command` | None | Get the signature from this program: for a [key in a device](@/docs/signers.md) |
| `--public-key` | None | The public key of `--signer-command`. Every signature is checked with it |
| `--signer-timeout` | `60` | The longest time for `--signer-command`, in seconds |
| `--url` | Required | The service |
| `--ca` | The authorities of the system | Trust only the certificate authorities in this PEM file |
| `--allow-classical-tls` | Off | Allow TLS without ML-KEM, and TLS 1.2 |
| `--require-post-quantum-certificate` | Off | Send nothing to a service without a [certificate](@/docs/tls.md#two-certificates) with ML-DSA |
| `--allow-http` | Off | Allow an `http` URL, for a service on this machine only, such as one behind a proxy |
| `--service-key` | Required | The public key of the service, or several in one file |
| `--service-name` | None | Require that the receipt names this service |
| `--keys-statement` | None | The signed statement of the service about its keys, which `fetch-keys` saves |
| `--operator-key` | None | The public key of the operator, to check who signed that statement |
| `--known-statement` | None | A statement about the keys that you have from before. An older one is refused |
| `--timeout` | `60` | The longest time for all lists together, in seconds |
| `--allow-classical-receipt` | Off | Take a receipt that is not signed with ML-DSA |
| `--text` | Off | Print a few lines for people in place of JSON |
| `--directory` | Required | The directory of this series, which only this command writes to. It is made if it is not there |
| `--issuer` | Required | Who makes the statement, for example a URL of yours. Public for ever |
| `--series` | Required | The name of the series, the same for all its lists. Public for ever |
| `--next-number` | None | Go on with this number, once: after a restore, or in a new directory for a series that has lists |
| `--allow-personal-subject` | Off | Take a series that looks like a telephone number, an email address or a SIP address |
| `--certificates` | None | Your [certificate](@/docs/issuer-certificates.md) and those between it and the root, in one file. All are public for ever |
| `--files-from` | None | Read more names of files from here, one on each line. `-` is standard input |
| `--keep-paths` | Off | Take the names with their directories. They get into the list and into each proof |

## scitt-client inspect

Shows what is in a statement, a receipt or a public key, and checks nothing. It has
no options.

```sh
scitt-client inspect release.statement | jq -c '[.issuer, .subject, .algorithm]'
```

```text
["https://issuer.example","urn:example:release:2.1","ML-DSA-65"]
```

## scitt-client mcp

Gives an [AI agent](@/docs/agents.md) tools to check statements and, if you allow it, to
register its own. It speaks the Model Context Protocol on standard input and output.

| Option | Default | Meaning |
|---|---|---|
| `--dir` | None | A directory whose files the tools can read, with all below it. Can be repeated |
| `--trust-issuer` | None | An issuer that you trust: its name, and a file with its public keys. Can be repeated |
| `--issuer-root` | None | An issuer that you trust by [certificate](@/docs/issuer-certificates.md): its name, and a file with the one that its own has to lead to. Can be repeated |
| `--issuer-purpose` | Code signing | As for `verify` |
| `--service-key` | None | As for `verify` |
| `--service-name` | None | As for `verify` |
| `--require-receipts` | 1 if there is a `--service-key` | As for `verify` |
| `--keys-statement` | None | As for `verify` |
| `--operator-key` | None | As for `verify` |
| `--known-statement` | None | As for `verify` |
| `--allow-classical-signatures` | Off | As for `verify` |
| `--url` | None | The service that the tools ask. Without it they use no network |
| `--ca` | The authorities of the system | As for `register` |
| `--allow-classical-tls` | Off | As for `register` |
| `--require-post-quantum-certificate` | Off | As for `register` |
| `--allow-http` | Off | As for `register` |
| `--allow-register` | Off | Let the agent sign statements in your name and register them. **An entry is for ever** |
| `--issuer` | None | Your name in these statements |
| `--allow-subject` | None | How the subject of such a statement has to begin. Can be repeated |
| `--allow-personal-subject` | Off | Let the agent take a subject that looks like a telephone number, an email address or a SIP address |
| `--statements-dir` | None | Where the registered statements are kept, each with its receipt |
| `--max-entries` | `10` | The most statements that are sent until the program ends |
| `--timeout` | `45` | The longest time for one registration, in seconds. Many programs give up after 60 |
| `--key` | This or `--signer-command`, with `--allow-register` | The file with your private key |
| `--signer-command` | None | As for `sign`. It must not need the terminal |
| `--certificates` | None | As for `sign` |
| `--public-key` | None | As for `sign` |
| `--signer-timeout` | `60` | As for `sign` |

## Exit status

| Status | Meaning |
|---|---|
| 0 | Done. For `register` and `verify`: everything that was asked for is proven. For `find`: something fits |
| 1 | A file could not be read or written, or is there already, or the program of `--signer-command` gave no signature |
| 2 | The command line is wrong. There is no JSON then |
| 3 | An input is malformed or breaks a rule |
| 4 | A check failed: signature, certificate, receipt, file or the statement about the keys |
| 5 | The service refused the statement, or a receipt for it |
| 6 | The service accepted the statement, and no receipt came in time: `location` is for `--resume`. For `fetch-proof` and `find`: too few witnesses have signed yet |
| 7 | Nothing was registered now: no connection, none with ML-KEM, or the service is too busy |
| 8 | Unknown whether it is registered: the answer was lost, or `--resume` got none |
| 9 | The service does not keep to the protocol |
| 10 | No receipt under the algorithm of `--algorithm`, no proof, no such entry, or nothing that fits what `find` looks for. This does not prove that the statement is not registered |
| 11 | Everything verifies, and a signature that is needed is not post-quantum. `--allow-classical-signatures` lets it count |
| 12 | The statement **is** registered, and only a classical receipt came. It is checked and saved |
| 13 | Every signature verifies, and the receipt rests on a withdrawn key alone. That proves no registration, though there may be an entry |
| 14 | The log signed the checkpoint of the proof, and too few witnesses of `--witness-policy` did |

**After 8** a service such as scitt-server, which names an entry by the hash of
the statement, can be asked with `fetch-entry --statement FILE`, which sends nothing. Or send the statement again: the same one never gets a second entry there.

## On the network

- `https` with TLS 1.3 and ML-KEM. A service without it is refused, and nothing is
  sent. `http` needs `--allow-http`, and is for `localhost` and loopback addresses only.
- No redirect is followed, and no proxy is used: the variables such as
  `HTTPS_PROXY` are ignored.
- At most 4 requests send the statement, and 16 ask for the receipt.
- An answer is read up to 65,537 bytes, a set of keys and the statement about them up to
  4,194,305. `find` reads 256 statements in one answer, one answer after the other.

## The same thing under other names

The three ways to the service do not use the same words:

| Thing | `scitt-client` | [HTTP](@/docs/http-api.md) | [MCP](@/docs/agents.md) |
|---|---|---|---|
| Name of an entry | `entry` in the output, `ENTRY` for `fetch-entry`, `/entries/ID` for `--resume`, `search --entry` of `scitt-server` | `{id}` in the address | `entry` |
| A receipt beside the statement | `--receipt`, once for each | The body of the answer | `receipts`, a list |
| An issuer that you trust | `verify --issuer-key FILE` | | `--trust-issuer NAME FILE` at the start |
| Beginning of a subject | `'urn:example:*'`, with a star, for `find` and `search` | | `subject_prefix`, without a star |
| It went well | `result` is `ok`, exit status 0 | 200, or 201 for a new receipt | `verdict` is `verified` |
| It did not | `error`, exit status | Status and `title` | `verdict` and `reason` |

## Not in this version

Access tokens, proxies and encrypted private keys. Whether a
certificate was revoked is not checked.
