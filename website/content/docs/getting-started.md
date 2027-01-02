+++
title = "Get started"
description = "Install two programs, register a statement about a file, check it, and see what happens when the file changes."
weight = 11

[extra]
group = "start"
+++

This page shows the whole idea on one machine. You sign a
[statement](@/docs/glossary.md#statement) about a file, a service writes it into a
[log](@/docs/glossary.md#log) and gives you a [receipt](@/docs/glossary.md#receipt), and then
you check the file. Do this once before you read anything else.

You need Linux on x86_64 or aarch64 with `curl`, `sudo` for the first step, and two terminals.
Make a new, empty directory and run every command in it.

After each command you see what it prints. There, `<words>` stand for text that is different on
your machine, and `…` for lines that are left out here.

**In a hurry?** After step 1, `scitt-server try ./try` does the steps 2 to 4 for you, and says what to type
next. From version 0.5 on; [more about it](@/docs/server.md#scitt-server-try). The steps below show what each part
is for.

## 1. Install the programs

`scitt-server` is the service that keeps the log. `scitt-client` signs, registers and checks.

Download both, and compare them with their checksums:

<!-- docs-test: system -->
```sh
url=https://github.com/NormB/scitt-server/releases/download
cpu=$(uname -m)-unknown-linux-musl
curl -fsSLO $url/scitt-server-v0.5.0/scitt-server-0.5.0-$cpu.tar.gz
curl -fsSLO $url/scitt-client-v0.7.0/scitt-client-0.7.0-$cpu.tar.gz
curl -fsSL $url/scitt-server-v0.5.0/SHA256SUMS $url/scitt-client-v0.7.0/SHA256SUMS \
  | sha256sum -c --ignore-missing
```

```text
scitt-server-0.5.0-<cpu>-unknown-linux-musl.tar.gz: OK
scitt-client-0.7.0-<cpu>-unknown-linux-musl.tar.gz: OK
```

`OK` means that the download is complete. It does not show who made the programs, because the list
comes from the same place. For that, each archive also has a signature. If you have the
[GitHub CLI](https://cli.github.com/) and are logged in with `gh auth login`, check it with the next command.
Without an account, [cosign](@/docs/install.md#check-without-an-account) checks the same. For this try you can
also go on without:

<!-- docs-test: system -->
```sh
for file in scitt-*.tar.gz; do
  gh attestation verify "$file" --repo NormB/scitt-server \
    --signer-workflow NormB/scitt-server/.github/workflows/release.yml >/dev/null \
    && echo "$file: made by the project"
done
```

```text
scitt-client-0.7.0-<cpu>-unknown-linux-musl.tar.gz: made by the project
scitt-server-0.5.0-<cpu>-unknown-linux-musl.tar.gz: made by the project
```

Now unpack and install them:

<!-- docs-test: system -->
```sh
cpu=$(uname -m)-unknown-linux-musl
tar -xzf scitt-server-0.5.0-$cpu.tar.gz
tar -xzf scitt-client-0.7.0-$cpu.tar.gz
sudo install scitt-server-0.5.0-$cpu/scitt-server \
  scitt-client-0.7.0-$cpu/scitt-client /usr/local/bin/
scitt-server --version
scitt-client --version
```

```text
scitt-server 0.5.0
scitt-client 0.7.0
```

The two archives and the two directories that `tar` made can go now. On another system, or to build
the programs yourself, see [install](@/docs/install.md). Without `sudo`, copy the two programs into a directory of
your own that is in your `PATH`.

## 2. Make your key

You sign with a private key, and others check your signature with the public one:

```sh
scitt-client keygen --out issuer.pem
```

```text
{
  "command": "keygen",
  "key": {
    "post_quantum": true,
    "thumbprint": "<thumbprint>",
    "type": "ml-dsa-65"
  },
  "private_key": "issuer.pem",
  "public_key": "issuer.pem.pub",
  "result": "ok",
  "warnings": []
}
```

`issuer.pem` is the private key: never give it away. `issuer.pem.pub` is the public key, for
everybody. An [issuer](@/docs/glossary.md#issuer) is whoever signs a statement, so here that is
you.

## 3. Make a log

The client talks to the service over HTTPS, so the service needs a certificate. This command
makes one that is good for a try on your own machine:

```sh
scitt-server cert create --name localhost --dir ./tls >/dev/null
```

It prints nothing here, and makes five files in `tls/`:

- `ca.pem` tells the client which certificates to trust. You need it in step 5.
- `ml-dsa-cert.pem` and `ml-dsa-key.pem` are the certificate of the service and its private key, for programs
  that know the newer signatures, as `scitt-client` does. Step 4 uses them.
- `cert.pem` and `key.pem` are the same for older programs. You do not need them here.

Now make the log, and say who may write into it:

```sh
scitt-server init --data ./log --url https://localhost:8443 \
  --issuer https://issuer.example issuer.pem.pub
```

```text
log:         https://localhost:8443
receipt key: <thumbprint>
first entry: <time>, by the clock of this machine
If that time is wrong, remove ./log and the anchor file, and make the log again: no time can be changed later.
Give ./log/receipt-public-key.pem to those who check receipts,
…
Move ./log/operator-key.pem off this machine and keep it. <more text>
…
Start the service with its certificate and the key of that:
scitt-server serve --data ./log --tls-cert FILE --tls-key FILE
…
```

`--issuer` takes a name and a public key. From now on, whoever signs with your key can register
statements in the name `https://issuer.example`. That name is made up, and nobody opens it as an
address. For real use, take an address that belongs to you.

The rest of the text is advice for a real service. For this try:

- **The command `scitt-server serve` that it prints is not complete.** `FILE` stands for a file of yours.
  Step 4 has the command with your files.
- **Leave `operator-key.pem` where it is.** Whoever has it can change who may register, so a real
  service does not keep it. The [next page](@/docs/first-statement.md#put-the-operator-key-away) moves it.
- **Look at the time of the first entry.** It has to be right, because no later entry can have an earlier one.
- **Two warnings** are about the anchor file and about one operator key. Nothing is wrong.
  [Backup](@/docs/backup.md) and [keys](@/docs/keys.md) explain them.

## 4. Start the service

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
…
log:         https://localhost:8443, 2 entries
checked:     every entry
receipt key: <thumbprint>
…
listening on 127.0.0.1:8443, https
```

What is left out here are three limits, the certificate, and two notes that matter for a real service only:
the anchor file again, and `CLIENT LIMITS`, about a proxy. Nothing is wrong as long as the program keeps
running after `listening on`.

There are 2 entries already. The service wrote them itself: who may register, and the list of its keys.

It does not give the prompt back. Leave it, open the second terminal, and go to the same directory
there.

## 5. Sign a file and register it

Take any file. Here it is a new one with one line:

```sh
echo "the content of version 2.1" > release.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:release:2.1 --out release.statement release.txt
```

```text
{
…
  "digest": {
    "algorithm": "sha-256",
    "hex": "<digest>"
  },
…
  "result": "ok",
  "statement": "release.statement",
  "subject": "urn:example:release:2.1",
  "warnings": []
}
```

The statement says: "I, `https://issuer.example`, sign that `urn:example:release:2.1` is the file
with this [digest](@/docs/glossary.md#digest)". A digest is a fingerprint of the file. The file
itself is not in the statement, and nothing was sent yet.

**The subject is a name that you choose.** Any text works here, and the operator of another log may ask for a
certain beginning. Take one that only you would use, such as an address of your own with the version, `https://example.com/tool/2.1`. Others search the log by
it, so keep to one form. It stays public for ever: put no name of a person into it.

Now send the statement to the service:

```sh
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out release.receipt release.statement
```

```text
{
…
  "not_proven": [
…
  ],
  "proven": [
…
  "receipt": "release.receipt",
  "result": "ok",
…
}
```

**`"result": "ok"` is what counts.** The list `not_proven` is no failure. It says what a receipt cannot
show at all, for example that your statement is true, or what is checked only in step 6. The
[next page](@/docs/first-statement.md#the-receipt) goes through it.

The service wrote the statement into its log. Its answer was the receipt, which the client
checked and saved as `release.receipt`. Here you are both sides. In real use somebody else runs
the service, so that nobody has to take your word alone.

`--ca` tells the client to trust the certificate that you made. `--service-key` is the public key
that receipts are checked with. You run the service yourself, so you take the key from its
directory. The operator of another service has to give it to you.

## 6. Check the file

This needs the file, the statement, the receipt and two public keys: yours, and that of the service. It needs no service and no
network:

```sh
scitt-client verify --text --statement release.statement --issuer-key issuer.pem.pub \
  --file release.txt --receipt release.receipt \
  --service-key log/receipt-public-key.pem
```

```text
Signed, registered and not changed. The subject was NOT compared: none was given.
issuer: https://issuer.example
subject: urn:example:release:2.1
entry: <entry>
issuer key: <thumbprint> (ml-dsa-65)
service: https://localhost:8443
registered at: <time>, by the clock of the service
service key: <thumbprint> (ml-dsa-65)
Proven:
…
Not proven:
…
```

**The first line is the answer.** Under it are what the statement is about, who registered
it and when, and what is proven and what is not. Compare the two thumbprints with those that the owners of the
keys show you.

**It checks only what you give it, and says so.** Here it compared no subject, because you gave none: the statement
and the file of an older version would pass too. `--subject` names the version that you want, as in step 7. Without
`--receipt` and `--service-key` the first line says `Registration was NOT checked: no receipt was given.` The exit status is still 0, because
everything that you asked for is proven. So a script always has to give all of these options, and then the exit
status is enough. Without `--text` the answer is JSON, for programs.

## 7. Change the file, and check again

<!-- docs-test: both -->
```sh
echo "one more line" >> release.txt
scitt-client verify --text --statement release.statement --issuer-key issuer.pem.pub \
  --file release.txt --receipt release.receipt \
  --service-key log/receipt-public-key.pem \
  || echo "exit status: $?"
```

```text
scitt-client verify: release.txt is not the file of this statement
NOT OK: file-digest
issuer key: <thumbprint> (ml-dsa-65)
Proven:
…
exit status: 4
```

The answer is `NOT OK`, and the exit status is not 0. Under `Proven` is only that your key
signed the statement, and nothing about this file. In a terminal you also see a line `help:` with the address of
the page that says what to do. One changed byte is enough. For the program a changed file
and a wrong file are the same: it knows only that this file has another fingerprint than the one that was
signed. If you ever see this message, do not use the file, and get it again.

To make the new file
pass, somebody needs your private key and a new statement. That statement would be one more entry
in the log, where everybody can see it.

Put the old content back, and the check is good again. This time `--subject` says which version you want:

```sh
echo "the content of version 2.1" > release.txt
scitt-client verify --text --statement release.statement --issuer-key issuer.pem.pub \
  --file release.txt --receipt release.receipt \
  --service-key log/receipt-public-key.pem \
  --subject urn:example:release:2.1
```

```text
Signed, registered and not changed.
issuer: https://issuer.example
subject: urn:example:release:2.1
entry: <entry>
issuer key: <thumbprint> (ml-dsa-65)
service: https://localhost:8443
registered at: <time>, by the clock of the service
service key: <thumbprint> (ml-dsa-65)
Proven:
…
Not proven:
…
```

## Give the file to others

Whoever gets `release.txt` also needs the statement, the receipt and the two public keys. **Do not send the keys
only in the same parcel.** Somebody who swaps the file could swap the statement and the keys too, and every
check would pass. Put your key where people know that it is yours, for example on your website. They get the key
of the service from its operator. [Where a receiver gets the keys](@/docs/first-statement.md#keys-for-others)
shows how to compare them.

| File | What it is | Who gets it |
|---|---|---|
| `release.statement`, `release.receipt` | The statement and its receipt | Everybody who gets the file |
| `issuer.pem.pub` | Your public key | Everybody, from you |
| `log/receipt-public-key.pem` | The public key of the service | Everybody, from the operator |
| `issuer.pem` | Your private key | Nobody |
| `log/`, `log.anchor` | The log with its keys, and a file that shows if the log is an old copy | Nobody |
| `tls/` | The certificate and its keys | `tls/ca.pem` goes to clients, the rest to nobody |

The next page goes on with these files and with the running service. When you have finished, stop
the service with Ctrl-C and delete the directory.

## If it does not work

Look for your message here, or in [when something goes wrong](@/docs/errors.md):

- [`command not found`](@/docs/errors.md#command-not-found)
- [`is there already, and no file is written over`](@/docs/errors.md#exists)
- [`Address in use`](@/docs/errors.md#address-in-use)
- [`Connection refused`](@/docs/errors.md#connection-refused)
- [`invalid peer certificate: UnknownIssuer`](@/docs/errors.md#unknown-issuer)
- [`failed to lookup address information`](@/docs/errors.md#no-such-host): the name in `--url` is wrong
- [`the URL of the service has a wrong form`](@/docs/errors.md#url-form)
- [`there are bytes after the item`](@/docs/errors.md#not-a-statement): the file is no statement

## Next

- [Look inside your first statement](@/docs/first-statement.md): what is proven, and what is not.
- [Run it under systemd](@/docs/systemd.md): a service that others can use.
- [Glossary](@/docs/glossary.md): each word of these pages in two or three sentences.
