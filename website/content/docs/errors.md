+++
title = "When something goes wrong"
description = "Your message, what happened, why, and what to do. Then each exit status and each word for an error."
weight = 15

[extra]
group = "start"
+++

Look for your message on this page. Each part says what happened and what to do, and has a command
that causes the error on purpose. These commands use the files and the running service of
[get started](@/docs/getting-started.md). They change nothing in the log.

## Read the message

- **`scitt-client`** prints an answer in JSON and one sentence, which is on standard error. In the JSON, `error` has one word for programs, and `help` the address
  of the part of this page that has the word. In a terminal that address is also the line after the
  sentence: `help: https://scitt-server.com/docs/errors/#status-4`. The
  [exit status](@/docs/client.md#exit-status) says what kind of error it is: `echo $?` shows it.
- **`scitt-server`** prints one sentence as its last line, and ends with the status 1. The lines
  before it are warnings. [Monitoring](@/docs/monitoring.md#what-it-says) explains them.
- **`the service refused the statement: 400 Rejected: issuer: ...`** comes from the service. The
  word before the last colon is in the table of the
  [HTTP interface](@/docs/http-api.md#errors), with all others.

Only the last lines are shown here.

## Before the service runs

### `can be used by others` {#key-permissions}

<!-- docs-test: stderr; exit 1 -->
```sh
cp issuer.pem open.pem && chmod 644 open.pem
scitt-client sign --key open.pem --issuer https://issuer.example \
  --subject urn:example:release:2.1 --out new.statement release.txt
```

```text
scitt-client sign: open.pem can be used by others (mode 644): run chmod 600 on it, and think about who may have read it
```

Others on this machine could read your private key. `chmod 600 open.pem` ends that. If somebody
else uses this machine, make a new key, and ask the
operator of the log to [take it in place of the old one](@/docs/policy.md).

### `is a public key: --key takes the private one` {#public-key}

<!-- docs-test: stderr; exit 3 -->
```sh
scitt-client sign --key issuer.pem.pub --issuer https://issuer.example \
  --subject urn:example:release:2.1 --out new.statement release.txt
```

```text
scitt-client sign: issuer.pem.pub is a public key: --key takes the private one
```

You sign with the private key. It is the file without `.pub` at the end: `issuer.pem`.

### `command not found` {#command-not-found}

Your shell does not find the program. `ls -l /usr/local/bin/scitt-*` shows whether both are there.
If they are not, do [the first step](@/docs/getting-started.md#1-install-the-programs) again. If
they are, `/usr/local/bin` is missing in your `PATH`: start them with the whole path.

`Exec format error` means that the program is for another processor. There are programs for x86_64
and aarch64.

### `is there already, and no file is written over` {#exists}

<!-- docs-test: stderr; exit 1 -->
```sh
scitt-client keygen --out issuer.pem
```

```text
scitt-client keygen: issuer.pem is there already, and no file is written over
```

You ran the command before. The programs never write over a file, because it could be your only
key. Take another name for `--out`. Delete the old file only if you are sure that you do not need
it.

`scitt-server cert create` and `scitt-server init` do the same, and say
`the file exists already` or `the anchor file exists already`. To try the page from the start,
take a new directory. A log also has a file beside its directory: `log.anchor` belongs to `log`.

### `there is no certificate for TLS` {#no-certificate}

<!-- docs-test: stderr; exit 1 -->
```sh
scitt-server serve --data ./log
```

```text
scitt-server: there is no certificate for TLS, and plain HTTP is off by default, on this machine too: while the server is down, any local program can take its port and answer in its place.
…
```

`serve` needs `--tls-cert` and `--tls-key`. [Get started](@/docs/getting-started.md#3-make-a-log)
makes the files, and [TLS](@/docs/tls.md) says how a real service gets them.

### `cert.pem: No such file or directory` {#no-certificate-file}

<!-- docs-test: exit 1 -->
```sh
scitt-server init --data ./cert-try --url https://localhost:9444 \
  --issuer https://issuer.example issuer.pem.pub >/dev/null 2>&1
scitt-server serve --data ./cert-try --listen 127.0.0.1:9444 \
  --tls-cert cert.pem --tls-key key.pem 2>&1 | tail -n 2
```

```text
scitt-server: cert.pem: No such file or directory (os error 2)
What to do: https://scitt-server.com/docs/errors/
```

There is no such file in this directory, and the service ended. The files that `cert create` made are in
`tls/`: give the names with that directory, as `tls/ml-dsa-cert.pem`.

### `there is no log here` {#no-log}

<!-- docs-test: stderr; exit 1 -->
```sh
scitt-server serve --data ./lgo \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
scitt-server: ./lgo: there is no log here
What to do: https://scitt-server.com/docs/errors/
```

The directory after `--data` is wrong, or you are in another directory than the one where you ran
`init`.

### `another process uses this directory` {#in-use}

<!-- docs-test: stderr; exit 1 -->
```sh
scitt-server serve --data ./log \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
scitt-server: ./log: another process uses this directory. If that is the service, stop it first
What to do: https://scitt-server.com/docs/errors/
```

The service runs already, perhaps in another terminal: `pgrep -a scitt-server` shows it. One log
has one service. Commands that change the log, such as `policy apply`, need it stopped too.

### `Address in use` {#address-in-use}

<!-- docs-test: stderr; exit 1 -->
```sh
scitt-server init --data ./port-try --url https://localhost:8443 \
  --issuer https://issuer.example issuer.pem.pub >/dev/null 2>&1
scitt-server serve --data ./port-try \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
…
scitt-server: 127.0.0.1:8443: Address in use (os error <number>)
What to do: https://scitt-server.com/docs/errors/
```

Another program has port 8443. Stop it, or take another port for the service. The port is also in
the address of the log, which can never be changed. So make the log again:

1. Delete the directory `log` and the file `log.anchor`.
2. Run `init` with `--url https://localhost:9443`.
3. Run `serve` with `--listen 127.0.0.1:9443`.
4. Write `https://localhost:9443` in every command after that.

## While you register

### `Connection refused` {#connection-refused}

<!-- docs-test: stderr; exit 7 -->
```sh
scitt-client register --url https://localhost:9443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out new.receipt release.statement
```

```text
scitt-client register: no connection, so the statement was not sent: localhost: Connection refused (os error <number>)
```

Nothing listens at this address. Look at the terminal of the service. It has to be still running, and not
to show the prompt again. If it ended, the reason is in its [last line](#no-certificate-file). If it runs,
compare the port after `listening on` with the one in `--url`.

### `invalid peer certificate: UnknownIssuer` {#unknown-issuer}

<!-- docs-test: stderr; exit 7 -->
```sh
scitt-client register --url https://localhost:8443 \
  --service-key log/receipt-public-key.pem --out new.receipt release.statement
```

```text
scitt-client register: no connection, so the statement was not sent: io: invalid peer certificate: UnknownIssuer. <more text>
```

The client does not trust the certificate of the service. You made that certificate yourself, so
add `--ca tls/ca.pem`. If you did, `ca.pem` is from another run of `cert create` than the
certificate of the service.

The word `Issuer` means the [authority](@/docs/glossary.md#certificate-authority) of the
certificate here, and not the issuer of your statement.

### `failed to lookup address information` {#no-such-host}

<!-- docs-test: stderr; exit 7 -->
```sh
scitt-client register --url https://log.invalid --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out new.receipt release.statement
```

```text
scitt-client register: no connection, so the statement was not sent: log.invalid: failed to lookup address information: <reason>
```

The name in `--url` does not exist: look for a typing error. The reason at the end can be `Try again`,
and that does not help here. Correct the name and run the command again.

### `the URL must be https` {#not-https}

<!-- docs-test: stderr; exit 3 -->
```sh
scitt-client register --url http://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out new.receipt release.statement
```

```text
scitt-client register: the URL must be https; <more text>
```

Write `https://` in `--url`. Plain `http` is only for a service behind a
[proxy](@/docs/tls.md#behind-a-proxy) on the same machine.

### `the URL of the service has a wrong form` {#url-form}

<!-- docs-test: stderr; exit 3 -->
```sh
scitt-client register --url localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out new.receipt release.statement
```

```text
scitt-client register: url: the URL of the service has a wrong form
```

`https://` is missing at the start. The whole address is `https://localhost:8443`: `https://`, the name,
and the port if it is not 443.

### `the issuer is not one that this log takes statements from` {#unknown-name}

<!-- docs-test: stderr; exit 5 -->
```sh
scitt-client keygen --out stranger.pem >/dev/null
scitt-client sign --key stranger.pem --issuer https://stranger.example \
  --subject urn:example:release:2.1 --out stranger.statement release.txt >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out new.receipt stranger.statement
```

```text
scitt-client register: the service refused the statement: 400 Rejected: issuer: the issuer is not one that this log takes statements from
```

The name after `sign --issuer` is not in the [policy](@/docs/glossary.md#policy) of the log.
Compare it with the name that you gave to `init --issuer`: it has to be the same, letter by letter.
To let a new issuer in, the operator [changes the policy](@/docs/policy.md#admit-a-new-issuer).

### `the issuer has no key with this kid` {#unknown-key}

<!-- docs-test: stderr; exit 5 -->
```sh
scitt-client sign --key stranger.pem --issuer https://issuer.example \
  --subject urn:example:release:2.1 --out wrong-key.statement release.txt >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out new.receipt wrong-key.statement
```

```text
scitt-client register: the service refused the statement: 400 Rejected: key: the issuer has no key with this kid: it is the thumbprint of the key, RFC 9679
```

The log knows this name, but with another key. (`kid` is short for *key identifier*.) Sign with the
key whose `.pub` file the operator has. If you made a new key, the operator has to
[add it](@/docs/policy.md#admit-a-new-issuer).

### `the service sent a receipt that is not valid here` {#wrong-service-key}

<!-- docs-test: stderr; exit 4 -->
```sh
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key stranger.pem.pub --out new.receipt release.statement
```

```text
scitt-client register: the service sent a receipt that is not valid here, so nothing is proven, but there may be an entry: signature: the signature does not verify
```

The file after `--service-key` is not the key of this service. On your own machine it is
`log/receipt-public-key.pem`. For another service, ask its operator. **If you are sure that the
key is right, do not trust the answer:** somebody else may be answering in place of the service.

The statement may be in the log already. Run the command again with the right key: the same
statement never gets a second entry.

### `curl` ends with `handshake failure` {#handshake-failure}

<!-- docs-test: stderr; exit 35 -->
```sh
curl -sS --curves X25519 --cacert tls/ca.pem https://localhost:8443/
```

```text
curl: (35) <words> handshake failure
```

The service takes only connections with [ML-KEM](@/docs/glossary.md#ml-kem). OpenSSL has it from
version 3.5 on, and `curl --version` shows the version that your `curl` uses. (The option
`--curves` above makes a new `curl` behave like an old one.) Use `scitt-client`, which has its own.
[TLS](@/docs/tls.md) says how to let older clients in, and what that costs.

## While you check

### `is not the file of this statement` {#file-digest}

<!-- docs-test: stderr; exit 4 -->
```sh
echo "another file" > another.txt
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --file another.txt
```

```text
scitt-client verify: another.txt is not the file of this statement
```

The file changed after it was signed, or it is another file. **This is what the check is for.** Do
not use the file, and get it again from where it came from. A program that changes line ends or
unpacks a file while it copies has the same effect.

### `the signature of the issuer: signature: the signature does not verify` {#issuer-signature}

<!-- docs-test: stderr; exit 4 -->
```sh
scitt-client verify --statement release.statement --issuer-key stranger.pem.pub
```

```text
scitt-client verify: the signature of the issuer: signature: the signature does not verify
```

The statement was not signed with the key of `--issuer-key`, or somebody changed the statement.
Make sure that you have the right public key, from the issuer and not from whoever gave you the
statement.

`the receipt: signature: the signature does not verify` is the same for the receipt and
`--service-key`.

### `the text is not one PEM block of a public key` {#not-a-public-key}

<!-- docs-test: stderr; exit 3 -->
```sh
scitt-client verify --statement release.statement --issuer-key issuer.pem
```

```text
scitt-client verify: issuer.pem: key: the text is not one PEM block of a public key
```

You gave a private key, or a file that is no key. The public key has `.pub` at its end:
`issuer.pem.pub`.

### `a receipt is not a statement` {#wrong-file}

<!-- docs-test: stderr; exit 3 -->
```sh
scitt-client verify --statement release.receipt --issuer-key issuer.pem.pub
```

```text
scitt-client verify: release.receipt: header: a receipt is not a statement
```

The two files are in each other's place. `scitt-client inspect FILE` says in `kind` what a file is.

### `there are bytes after the item` {#not-a-statement}

<!-- docs-test: stderr; exit 3 -->
```sh
scitt-client verify --statement release.txt --issuer-key issuer.pem.pub
```

```text
scitt-client verify: release.txt: encoding: there are bytes after the item
```

This file is no statement. Often it is the file that you signed: that one belongs after `--file`, and
`release.statement` after `--statement`. With `register`, the statement is the last word of the command.
Another file can give another sentence after `encoding:`.

## By exit status of scitt-client

`echo $?` shows the status of the last command. The word is `error` in the JSON. The sentence in `message` has
the details.

### 1: a file {#status-1}

| Word | What happened, and what to do |
|---|---|
| `exists` | The file that it should write [is there already](#exists) |
| `file` | A file cannot be read or written. The message names it and says why |
| `key-permissions` | Others can read your [private key](#key-permissions) |
| `busy` | Another `list close` is at work in this directory. Wait until it ends. From version 0.6 on |
| `signer-command` | The program of `--signer-command` [gave no signature](@/docs/signers.md#if-it-does-not-work) |

### 2: the command line {#status-2}

An option is missing, unknown or has a wrong value. There is no JSON. `scitt-client COMMAND --help` lists
the options.

### 3: an input {#status-3}

Nothing was sent. A file or an option breaks a rule:

| Word | What happened, and what to do |
|---|---|
| `file` | The file of `--file` is missing in the command, or a key file is too long or no text |
| `key` | The file is [no public key](#not-a-public-key), [the public one in place of the private one](#public-key), or not one for this use |
| `header`, `encoding`, `claims`, `statement`, `unknown-file` | The file is [no statement](#not-a-statement). Perhaps [two files are in each other's place](#wrong-file) |
| `url` | [Not `https`](#not-https), or [no whole address](#url-form) |
| `certificate-authority` | The file of `--ca` has no certificate that can be used |
| `no-post-quantum-key` | The file of `--service-key` has no key for ML-DSA. If the service has none, `--allow-classical-receipt` takes the other |
| `only-withdrawn-keys` | All your keys of the service are [withdrawn](@/docs/change-keys.md#what-users-of-the-service-do): fetch them again |
| `keys-statement` | The file of `--keys-statement` is not one that `fetch-keys` saved, or there is one too many |
| `policy` | The file of `--known-policy` is not one that `fetch-witness-policy` saved |
| `service-name`, `require-receipts` | Give a `--service-key` for each service: one for each `--service-name`, and as many as `--require-receipts` asks for |
| `note`, `no-log`, `no-statement` | The file of `--witness-policy` or `--proof` is not whole. [Proofs](@/docs/proofs.md) shows how both are made. For the commands `list`: a list or a proof has a wrong form, a name twice, or a name that no list can have |
| `chain`, `certificate-time` | A file with [certificates](@/docs/issuer-certificates.md#what-has-to-hold) cannot be used |
| `proof`, `critical` | A part of the statement or the receipt breaks a rule that the message names. Get the file again |
| `claim-length`, `claim-character`, `header-length`, `certificates` | `sign` wrote nothing: a name is too long or has a control character, or there are too many certificates |
| `personal-subject` | `sign` wrote nothing: the subject looks like a telephone number, an email address or a SIP address. Take one that [says nothing about a person](@/docs/personal-data.md#what-to-keep-out). From version 0.3 on, which also has `--allow-personal-subject` |
| `content-type` | `sign` wrote nothing: `scitt-list` in a content type is kept for lists of files, from version 0.5 on. Give the file another content type. From version 0.4.1 on |
| `entry` | The address of `--resume` is not one of an entry: `/entries/` and 64 characters |
| `name` | The list has no file with this name, or it was removed. `list remove` changed nothing. From version 0.5 on |
| `restored` | `list close` made no list: its directory was copied or restored, and the log can have newer lists. [With a timer](@/docs/lists.md#with-a-timer) says what to do. From version 0.6 on |
| `series`, `number` | The directory of `list close` is of another series or issuer, or `--next-number` is taken: it is for one run, and no timer has it. From version 0.6 on |
| `limit` | A file, a name or a list is longer than allowed. The message says how much is allowed |
| `unsupported` | The file uses something that this version does not know |

### 4: a check failed {#status-4}

**Do not use the file until you know why.**

| Word | What happened, and what to do |
|---|---|
| `file-digest`, `digest` | [It is another file](#file-digest) than the one that was signed |
| `signature`, `key` | The key does not fit, or the bytes were changed: [the issuer](#issuer-signature) or [the service](#wrong-service-key) |
| `subject` | The statement is about something else than what you gave with `--subject`, such as another version. The message names it. From version 0.7 on |
| `other-entry` | The service sent another statement than the one that you asked for with `fetch-entry`. Nothing was saved. Do not trust this service, and ask its operator. From version 0.4 on |
| `not-registered` | There is [no receipt of a service that you gave](@/docs/receipts.md#what-each-receipt-shows) |
| `proof`, `header`, `claims`, `encoding`, `critical`, `unsupported`, `note`, `limit` | The statement, the receipt or the proof breaks a rule, or the receipt is of another statement. Get the file again |
| `content-payload` | The statement has its content in it, and no digest of a file: leave out `--file` |
| `digest-algorithm` | The statement has another kind of digest than you gave |
| `issuer`, `other-log` | The receipt or the list of keys is of another service. Compare `--service-name` and `--service-key` |
| `chain`, `certificate-time`, `certificate-name` | The [certificate of the issuer](@/docs/issuer-certificates.md#what-has-to-hold) |
| `old-keys-statement`, `old-policy` | You have a newer one. Somebody shows you an old state: ask the operator |
| `list-missing` | `list check` found no list for a number in between. The message names it. Ask the issuer for that list. From version 0.5 on |
| `list-twice` | The issuer signed two different lists with one number. Keep both files, and ask the issuer. From version 0.5 on |
| `other-log`, from `find --since` | The log had another root at that number: it is another log, or it was changed. Keep what you have of it, and ask the operator. From version 0.5 on |
| `older-log` | `find --since`: the log has fewer entries than it had. It is another log, or entries are lost: keep what you have of it, and ask the operator. From version 0.5 on |
| `keys-contradiction`, `policy-contradiction` | The service signed two lists that contradict each other. Keep both files, and ask the operator |

### 5: refused {#status-5}

The word is `refused`, or `failed` if the service took the statement first and gave up later. The
[service refused](@/docs/http-api.md#errors) it, and the message has its reason. The most
frequent are [an unknown name](#unknown-name) and [an unknown key](#unknown-key).

If the message has 404 or 405 in it, the address in `--url` is often another web server and no SCITT service.

### 6: not yet {#status-6}

The word is `pending`. The service has the statement, and its receipt comes later, for example because it
[waits for witnesses](@/docs/witnesses.md#let-receipts-wait). `location` in the JSON is for
`register --resume`. Do not sign it again: that makes a second entry.

From version 0.4 on the word can be `no-witnessed-checkpoint`: `find` cannot read the log, because too few witnesses
have signed it yet. Search again later.

### 7: nothing was sent {#status-7}

| Word | What happened, and what to do |
|---|---|
| `no-connection` | [Nothing listens](#connection-refused), the [name](#no-such-host) does not exist, or the [certificate](#unknown-issuer) is not trusted |
| `no-post-quantum-tls` | The service has no [ML-KEM](@/docs/glossary.md#ml-kem). `--allow-classical-tls` lets it be |
| `no-post-quantum-certificate` | You demanded one with `--require-post-quantum-certificate`, and the service has none |
| `time` | `list close`: the time of `--timeout` was over before all lists were sent. The next run sends the others. From version 0.6 on |
| `busy` | Too many requests. Try again later. If the message has `read-only` in it, waiting does not help: the service [registers nothing](@/docs/systemd.md#if-it-does-not-work), so tell its operator |

### 8: nobody knows {#status-8}

The word is `unknown`, or `no-answer` if you asked with `--resume`. With `--resume` there can also be
`no-post-quantum-tls` and `no-post-quantum-certificate`, which [status 7](#status-7) explains.

The connection broke after the statement was sent, or the answer cannot be used. If the message has HTML in
it, another web server answered: correct `--url`. Otherwise ask for the receipt,
which sends nothing: `fetch-entry --statement FILE` with the same options as before. If the word is then
`no-entry`, register it again. With scitt-server the same statement never gets a second entry.

### 9: the protocol {#status-9}

The service answers in a way that the client does not expect. Often the address in `--url` is another web
server: ask it with `curl -i`, and look at the answer. If it is a SCITT service, tell its operator.

| Word | What is missing or wrong in the answer |
|---|---|
| `status` | The status has no meaning here, or the answer is too long |
| `no-keys`, `no-keys-statement`, `no-policy`, `no-proof` | The service does not give its keys, its signed list of keys, its policy or proofs |
| `keys-statement`, `policy`, `proof` | It gave one, and that breaks a rule |
| `no-location`, `location-origin` | It took the statement and did not say where the receipt will be, or named another host. There may be an entry |
| `not-a-receipt` | It answered with something that is no receipt. There may be an entry |
| `not-a-statement` | `fetch-entry` got something that is no statement. From version 0.4 on |
| `not-offered` | `find` needs the public files of a scitt-server, and this service does not have them. From version 0.4 on |
| `statements` | `find` got a part of the log in a wrong form. From version 0.4 on |

### 10: not available {#status-10}

| Word | What the service does not have |
|---|---|
| `not-available` | A receipt under the algorithm of `--algorithm`. That says nothing about whether the statement is registered |
| `no-proof` | [A proof](@/docs/proofs.md#if-it-does-not-work). That says nothing about whether the statement is registered |
| `no-entry` | The entry that you asked for with `fetch-entry`. Compare the name with `entry` in the output of `register`. Another service than scitt-server perhaps gives out no statements. From version 0.4 on |
| `no-match` | An entry that fits what you gave to `find`, in the whole log. That does not prove that there is none. From version 0.4 on |
| `not-all-read` | An entry that fits, in the part that `find` read. The message says how to go on. From version 0.4 on |
| `nothing-new` | An entry that fits, among those from `find --since` on. For a timer that is the good end. From version 0.5 on |

### 11: not post-quantum {#status-11}

The word is `classical-signature`. Every check passed, and a signature that is needed is
[classical](@/docs/glossary.md#classical). `verify --allow-classical-signatures` lets it count.

### 12: registered, with a classical receipt {#status-12}

The word is `classical-receipt`. The statement **is** registered, and only a
[classical](@/docs/glossary.md#classical) receipt came. It is checked and saved. Do not register again.

### 13: a withdrawn key {#status-13}

The word is `withdrawn-key`. The receipt is under a key that the service took back, for example because it was stolen. That proves nothing.
[Get a fresh receipt](@/docs/change-keys.md#if-a-receipt-key-was-stolen).

### 14: too few witnesses {#status-14}

The word is `quorum`. The proof has too few signatures of the [witnesses that you chose](@/docs/proofs.md#if-it-does-not-work).

## From the service

- An answer with 400 or more: [errors of the HTTP interface](@/docs/http-api.md#errors) has each word, and how
  to read the body with `curl`.
- `READ-ONLY`: [backup and the anchor file](@/docs/backup.md#the-anchor-file), or with `the clock` [the clock](@/docs/monitoring.md#the-clock).
- All capitals at the start of a line: [what the service says](@/docs/monitoring.md#what-it-says).
- `scitt-server follow` ends with 1, 3, 4 or 5: [what to do](@/docs/copies.md#get-a-message).

## Your message is not here

[Open an issue](https://github.com/NormB/scitt-server/issues) with the command and its last line. Leave private
keys and names of people out.

## Next

- [Get started](@/docs/getting-started.md)
- [Look inside your first statement](@/docs/first-statement.md)
