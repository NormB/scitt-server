# scitt-client

A command, and a library, for users of a
[SCITT](https://www.rfc-editor.org/rfc/rfc9943.html) transparency service. It
signs a statement about a file, registers the statement, and checks the
receipt that comes back. The file itself never leaves the machine: only its
digest is in the statement.

**Post-quantum by default.** Algorithms that are meant to resist quantum computers
are required, unless you allow less:

| Where | Default |
|---|---|
| Keys that `keygen` makes | ML-DSA-65 |
| Connections | TLS 1.3 with ML-KEM only |
| Receipts | ML-DSA |

ML-KEM (FIPS 203) protects traffic that is recorded today, and ML-DSA (FIPS 204)
signatures for years. Many services do not know ML-DSA yet:
[below](#post-quantum) is how to allow less.
[Post-quantum](https://scitt-server.com/docs/post-quantum/) has more.

```sh
cargo install --locked scitt-client@0.7.0
```

The command is for Unix. Building it needs a C compiler, for the cryptographic
library.

From 0.2.0 on, each [release on GitHub](https://github.com/NormB/scitt-server/releases)
has the program ready to run on any Linux on x86_64 and aarch64: it is static.
[Without a compiler](https://github.com/NormB/scitt-server/blob/main/crates/scitt-server/README.md#without-a-compiler)
has the commands, for `scitt-server`: put `scitt-client` in its place.

## An example

It needs a service and a file, here `release.tar.gz`.

```sh
SERVICE=https://log.example

# Once: a key pair of yours, and the public key of the service.
scitt-client keygen --algorithm ml-dsa-65 --out issuer.pem
scitt-client fetch-keys --url "$SERVICE" --out service.pem

# For each file.
scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject urn:example:release:2.1 --out release.statement release.tar.gz
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out release.receipt release.statement

# Anybody, at any time, without a network.
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --subject urn:example:release:2.1 \
  --file release.tar.gz --receipt release.receipt --service-key service.pem
```

**Give `verify` the subject that you wanted.** A statement about an older release is signed and
registered too, and without `--subject` nobody compares which one it is.

**`fetch-keys` proves nothing**, and it says so: whoever could forge a receipt
could also have sent the key. Compare the thumbprint that it prints with the
one that the operator of the service gave you another way. After that,
`service.pem` is your fixed point, and `register` saves no receipt that this
key did not sign.

The last command says what is proven and what is not:

```json
{
  "proven": ["issuer-signature", "wanted-subject", "file", "registered"],
  "not_proven": [
    "issuer-identity", "truth", "service-identity", "time", "position", "one-log", "newest",
    "key-state"
  ]
}
```

This is shortened: each word comes with a sentence, and the output also has
the issuer, the subject, the digest, the algorithm of each signature and what
the receipt says.

[Recipes](https://github.com/NormB/scitt-server/blob/main/crates/scitt-client/RECIPES.md) for
container images, SBOMs, VEX documents, in-toto statements and signatures of
cosign.

## Commands

| Command | What it does |
|---|---|
| `keygen` | Makes a key pair for ML-DSA-65, or with `--algorithm` for ML-DSA-87 or the classical ES256. The private key is in a file with the mode 0600, not encrypted |
| `sign` | Writes a statement: issuer, subject, time and the digest of the file, or the one of `--digest` |
| `fetch-keys` | Fetches the public keys of a service, unchecked, and its signed [statement about them](#withdrawn-keys) |
| `register` | Sends a statement, waits for the receipt, checks it against the key you give, and only then saves it. `--resume` goes on after a wait that was too long |
| `fetch-entry` | Fetches [an entry of the log](#entries-of-a-log) with a new receipt, checks the receipt, and saves the statement with it in one file |
| `find` | Looks in the public log of a scitt-server for [entries](#entries-of-a-log) of an issuer, or about a subject or a file. It checks nothing |
| `fetch-proof` | Fetches the [proof](#proofs-with-witnesses) that a statement is in the log and that witnesses signed the log, checks it, and saves it with the statement in one file |
| `fetch-witness-policy` | Makes a witness policy of what the log says of itself. **The log chose these witnesses, not you** |
| `attach` | Puts receipts, also of several services, into a new file with the statement. It checks nothing |
| `verify` | Checks the issuer's signature by key or by [certificate](#certificates), the file or its digest, and [the receipts](#statements-with-receipts) in the statement and in files. Only post-quantum signatures (ML-DSA, FIPS 204) count, unless you say otherwise. It needs no network |
| `list make`, `list sign`, `list prove`, `list remove`, `list check`, `list close` | Put [many files in one statement](#many-files-in-one-statement). Each is checked alone, and can be removed |
| `inspect` | Shows what is in a statement, a receipt or a public key, and checks nothing |
| `mcp` | Gives these checks to [an AI agent](#for-an-ai-agent), as tools |

`scitt-client <command> --help` has the options. No command writes over a file.
One that is interrupted can leave an empty file behind.

**The issuer and the subject are public for ever**, once they are registered,
and so is the digest. A digest of something that can be guessed, such as a
name or a number, tells it to whoever tries. Sign a file that also holds 128
random bits then.

`sign` refuses a subject that looks like a telephone number, an email address or a
SIP address, with status 3 and `personal-subject`. `--allow-personal-subject` takes
it. This is a guess by the form of the text: it does not find a name, or a number
that is written like any other.

`sign` and `list sign` warn of a UUID of version 1, 6 or 7, which holds the time at which
it was made, and of one of version 8, which can hold it. They sign all the same: for a
release it does no harm. For a call it says when that was, so take one of version 4.

`register` gives the same warnings, and one for a subject that looks personal, for each
statement that it sends, because another program can have signed it. It sends it all the
same, so the warning is for the next one.

### Before you upgrade to 0.3

`sign`, and the tool of `mcp` that registers, now refuse what looks personal. Nothing
that is registered changes: `verify` takes such statements, `register` sends one that is
signed already, and scitt-server refuses none of them.

To see beforehand which of your subjects are of that kind, look in a copy of the log, which
`scitt-server follow` makes:

```sh
scitt-server search --data ./copy | jq -r .subject | sort -u | grep -iE \
  '@|%40|(tel|sips?|mailto)(:|%3a)|(\+|%2b)[1-9]|[0-9]{3}([-. ()]|%20)+[0-9]{3}([-. ()]|%20)+[0-9]{4}|^[0-9]{10,15}$'
```

This finds all of them, and some that are not refused, such as package URLs. To be sure
of one, sign with it: `sign` sends nothing, and ends with status 3 if it refuses.

| Refused, and harmless | Take |
|---|---|
| Nothing but 10 to 15 digits, such as `1234567890` or the number of a barcode. A date and time, such as `20261228101500`, is taken | A name before it: `urn:example:order:1234567890` |
| Digits in groups of 3, 3 and 4, such as `urn:example:part:100-200-3000` | Other separators: `urn:example:part:100_200_3000` |
| A user and a host, such as `deploy@build.example`. `git@` is taken | The host first: `build.example/deploy` |

If a script has to go on with such subjects, give it `--allow-personal-subject`.

## Post-quantum

| | Default | The other choice |
|---|---|---|
| Connection | TLS 1.3 with X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024 (ML-KEM, FIPS 203). A service without one is refused, and nothing is sent | `--allow-classical-tls`, for one call: also TLS 1.2 and the curves P-256 and P-384. With a warning |
| Your key | ML-DSA-65 (FIPS 204) | `keygen --algorithm es256`. With a warning, there and at `sign` |
| Receipt | ML-DSA-65 or ML-DSA-87. Without such a key in the file of `--service-key` nothing is sent, because an entry cannot be taken back | `--allow-classical-receipt`, for one call |
| `verify` | A classical signature does not count, of the issuer or of a service. If it is needed, the status is 11 | `--allow-classical-signatures`, for one call. The output says of each signature what it is |

`register` does not refuse a statement that is signed with a classical key, and gives no
warning of it. Plain `http`, which has no TLS, is refused without `--allow-http`, and with
it each call [gives a warning](#on-the-network).

If the first receipt that comes is classical, and the service said where the
receipt is, `register` asks there for one under each ML-DSA key that you gave. If
none comes, there are two ends:

- The classical receipt verifies under a key that you gave. Then the statement
  **is** registered, the receipt is saved, and the status is 12.
- It does not. Then nothing is proven, though there may be an entry. Nothing is
  saved, and the status is 4.

The certificate of the service shows who it is. The client asks for one with ML-DSA
(FIPS 204) first, and takes a classical one too, because as far as we know no public
authority issues others. So somebody who can break classical signatures can still take
the place of the service, also if it has both and `--ca` trusts both. With
`--require-post-quantum-certificate` every signature of the certificates and of the
connection has to be one with ML-DSA, and nothing is sent to a service that has none:
the word in the JSON is then `no-post-quantum-certificate`. A service with two
certificates shows this client the one with ML-DSA, so the file of `--ca` needs the
authority of that one. `scitt-server cert create`
makes such a certificate. ML-DSA in TLS has no RFC yet: the numbers are those of
[draft-ietf-tls-mldsa](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/).

## Keys in a KMS, an HSM or a smart card

`sign` can get the signature from another program, so that the private key never is
in a file:

```text
scitt-client sign --signer-command ./sign-with-kms --public-key issuer.pub \
  --issuer https://you.example --subject urn:example:release:2.1 \
  --out release.statement release.tar.gz
```

- The program gets the bytes to sign on standard input, and writes the signature to
  standard output. It is started without a shell and without arguments.
- The signature is checked with `--public-key` before the statement is written.
- After 60 seconds it is ended; `--signer-timeout` changes that.

[Signers](https://github.com/NormB/scitt-server/tree/main/docs/signers) says how to write one, with examples for PKCS #11, AWS KMS and Google
Cloud KMS.

## Statements with receipts

A statement can carry its receipts: one file for whoever checks it later.

```sh
scitt-client attach --statement release.statement --receipt first.receipt \
  --receipt second.receipt --out release.scitt

scitt-client verify --statement release.scitt --issuer-key issuer.pem.pub \
  --file release.tar.gz --service-key first.pem --service-key second.pem \
  --require-receipts 2
```

`--service-key` is there once for each service that you trust, with all its keys in
one file. One of these services is enough, unless `--require-receipts` says more. Two
receipts of one service count once. **The program cannot know whether two services
belong to one operator.** That is for you to know.

The output has `receipts`, one object for each receipt: its `number`, its `file` or
`null` if it is in the statement, `service` if it verifies, `unproven` with what it
says of itself if it does not, and `result`:

| `result` | Meaning |
|---|---|
| `registered` | A service that you trust registered the statement |
| `classical` | It verifies, and does not count: its signature is not post-quantum |
| `withdrawn-key` | It verifies, but under a [withdrawn key](#withdrawn-keys) alone |
| `no-key` | It is of a service whose key you did not give, so it was not checked |
| `unsupported` | It has a kind of tree that this version cannot check |
| `unreadable` | It is not a receipt that this version can read, so nobody can say whose it is |
| `invalid` | It is wrong. If you gave a service key, the status is 4, also beside a good receipt |

In `proven`, `not_proven` and `signatures`, what is about a receipt has its number as
`receipt`. Receipts of scitt-ccf-ledger are checked, too. A statement can have 64
receipts at most. `inspect` shows what each says of itself, unchecked, as
`stated_receipts`.

With `--service-name` for each service, in the order of the keys, you also say what
it has to call itself. `--keys-statement` can be there several times: each belongs to
the service whose key it names.

## Entries of a log

Every command prints the name of an entry as `entry`. With it anybody can get the statement
and a new receipt from a scitt-server, in one file:

```text
scitt-client fetch-entry --url "$SERVICE" --service-key service.pem \
  --out release.scitt <entry>

scitt-client verify --statement release.scitt --issuer-key issuer.pem.pub \
  --file release.tar.gz --service-key service.pem
```

- The receipt is checked as `register` does it, and nothing is saved if it is wrong. The
  signature of the issuer is not checked: `verify` does that.
- `--statement FILE`, in place of the name, asks for the entry of a statement that you
  have. The receipts in it stay in the new file.
- If the service sends another statement than the one that you asked for, the status is 4,
  with `other-entry`. If there is no such entry, it is 10, with `no-entry`.
- Another service need not give out its statements. There `register --resume` fetches a
  receipt for a statement that you have.

`find` looks for entries whose name you do not know, the newest first:

```text
scitt-client find --url "$SERVICE" --file release.tar.gz --text
scitt-client find --url "$SERVICE" --issuer https://you.example \
  --subject 'urn:example:release:*'
```

| Option | What it takes |
|---|---|
| `--issuer NAME` | The exact name of the issuer |
| `--subject TEXT` | The exact subject. With `*` at its end it stands for all subjects that begin so |
| `--file FILE` | The file that the statement is about. Its digest is compared on this machine |
| `--digest HASH:HEX` | The digest, in place of the file. It finds only statements with this kind of digest |
| `--limit N` | The most entries to show: 20, unless you say another number |
| `--newest N` | How many entries of the log to read, from the newest back: 4096, unless you say another number |
| `--all` | Read the whole log |
| `--before N` | Begin before the entry with this index, to go on after an earlier search |
| `--since N[:ROOT]` | Read only the entries from this index on: what is new since the last run |

One of the first four is needed, and an entry has to fit all that you give.

- **The search is on your machine.** It reads the public files of the log, with 256
  statements each, and the service never learns what you look for. With ML-DSA-65 a
  thousand statements are about 4 MB. At a terminal one line says how much is read.
- **Nothing that it finds is checked.** Each match has its name as `entry`: `fetch-entry`
  gets it with a receipt that is checked.
- `searched` says which entries were read, and `next_before` is the number for `--before`
  if there are older ones. If nothing fits, the status is 10: the word is `no-match` if the
  whole log was read, and else `not-all-read`. **Neither proves that there is no such
  entry**: a service can leave entries out.
- If the service stops answering in the middle, the output has what was found before.
- **To hear of new entries under your name,** start `find --issuer NAME --since N` with a timer:
  0 the first time, then `next_since` of the output before. The status is 10 with
  `nothing-new` if there is none, and 4 with `older-log` if the log has fewer entries than
  before, or with `other-log` if it had another root then. If `--limit` left some out, `next_since` stays: give a higher limit, or go on with
  `--before`. An entry that you did not make means that somebody else has your key.
- To search often, or in a long log, keep a copy of it with
  [`scitt-server follow`](https://github.com/NormB/scitt-server/blob/main/crates/scitt-server/README.md#copies-of-a-log).

## Many files in one statement

An entry of its own for each file makes a log large, and it stays for ever. A list has
one line for each file, and the log gets one entry for the whole list:

```sh
scitt-client list make --out calls.list call-1.vcon call-2.vcon call-3.vcon
scitt-client list sign --list calls.list --series urn:example:calls --number 1 \
  --key issuer.pem --issuer https://you.example --out calls.statement
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out calls.receipt calls.statement
scitt-client attach --statement calls.statement --receipt calls.receipt --out calls.scitt
scitt-client list prove --list calls.list --statement calls.scitt \
  --out call-2.proof call-2.vcon

# Whoever has this file and its proof needs nothing of the others, and no network.
scitt-client verify --list-proof call-2.proof --file call-2.vcon \
  --issuer-key issuer.pem.pub --service-key service.pem

# Later: the file, its proof and its line go. The proofs of the others stay good.
rm call-2.vcon call-2.proof
scitt-client list remove --list calls.list call-2.vcon
```

**With a timer,** `list close` does the first four steps in one, counts the lists, and sends
those again that wait for the service:

```sh
scitt-client list close --directory calls --series urn:example:calls \
  --key issuer.pem --issuer https://you.example \
  --url "$SERVICE" --service-key service.pem call-1.vcon call-2.vcon call-3.vcon
```

- It keeps `1.list`, `1.statement` and `1.scitt` in the directory, then `2.list`, and so on.
- **If `closed` has a number, the files are in that list, whatever the status is.** Do not
  list them again: the next run sends what is in `waiting`.
- One directory for each series, and one series for each directory. After a restore give
  `--next-number` once. An image of a whole disk that is put back is not noticed.

- **Public** are the name of the series, the number, the time and one digest. The names
  and digests of the files are in the list and in the proofs only. The name of the
  series says nothing about a person.
- **The list is private, and nobody can make it again.** Without it there are no new
  proofs. Each line has a random number, so that nobody can guess what a removed line
  was about.
- **A removed line proves no deletion.** Nobody signs it, and a list can have one from the
  start. Until every copy of the random number is gone, also in backups and in proofs
  that you gave away, somebody can show what the line was about. A disk or a snapshot can
  keep the blocks of the old list.
- **A proof tells its reader** the number of lines of the list, the place of this one, and
  its name.
- **Without a receipt `verify` fails** with `not-registered`: a list alone says nothing
  about a log or a time. No proof says that the list has every file.
- **One series for each writer, and each number once.** `list check` takes the statements
  of a series and finds a missing number and two lists with one number. It cannot see that
  the newest list is missing: whoever expects one every hour has to look for it. So sign an
  empty list, too: `list make --files-from /dev/null`.
- **The name in the list is the last part of what you write,** `1.vcon` for `calls/1.vcon`.
  `--keep-paths` takes all of it: then the directories are in the list and in each proof.
- `--files-from -`, and `--names-from -` for `list remove` and `list prove`, read the names from standard
  input, one on each line. What is on the command line, other users of the machine can see.
  `list remove` prints how many lines it removed, and no name.
- If a command was interrupted, a file `calls.list.new` can be left: delete it.

A proof can be checked without this program, up to the digest that was signed:
[check-proof.sh](https://github.com/NormB/scitt-server/blob/main/docs/lists/check-proof.sh)
needs `sha256sum`, `xxd` and `jq`. The form is in the
[specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md#24-many-files-in-one-statement).

## A digest in place of the file

`verify --digest sha256:...` compares two digests and reads no file. Take the digest
from the thing itself, such as the image reference that you run or your own
`sha256sum`, and not from whoever gave you the statement.

## Proofs with witnesses

A receipt shows that the service signed. It does not show that the service signs the
same log for everybody. For that a log has witnesses: other operators who sign its
checkpoint only if it extends the last one that they saw. A proof has all of it in
one file, and nobody needs a network to check it:

```text
scitt-client fetch-proof --url "$SERVICE" --statement release.scitt \
  --witness-policy my-witnesses --out release.tlog-proof

scitt-client verify --proof release.tlog-proof --witness-policy my-witnesses \
  --issuer-key issuer.pem.pub --file release.tar.gz
```

The file has the format [tlog-proof](https://c2sp.org/tlog-proof) of C2SP: the
place of the statement in the log, the path to the root, and the checkpoint with its
signatures. The statement is in it as well, with the receipts that it carries.

**You choose the witnesses.** `my-witnesses` is a file in the format
[tlog-policy](https://c2sp.org/tlog-policy): the key of the log, the keys of the
witnesses, and how many are enough.

```text
log log.example/tlog/1+99be476f+BtdlVjpYXHKf...
witness w1 witness1.example+e5286426+BjxeK68WgkqeL...
witness w2 witness2.example+09a180d4+BpJPYcXtvTAWq...
witness w3 witness3.example+1464ff11+BjE671sSuzOkM...
group most 2 w1 w2 w3
quorum most
```

`fetch-witness-policy --url "$SERVICE" --out proposal` writes what the log proposes.
A dishonest log would name witnesses that suit it, so keep only those that you know.
The signed policy of the log goes into `proposal.policy-statement`. Next time give it as
`--known-policy`: an older one, or one that contradicts it, is refused.

**What a witness says is little.** It saw this state of the log, and the log only
grew since the last state that this witness saw. It says nothing about the entries,
about whether the log kept to its policy, or about the times in the log. A time beside
a witness is the word of that witness.

With 2 of 3 witnesses, one dishonest witness is enough to help a dishonest log show
two versions of itself; with 3 of 4 it takes two, and with 1 of 2 none. `verify` says
the number for your file as `witnesses_for_a_second_log`. A witness that the operator
of the log runs adds nothing. Two keys under one name are of one operator, and the
quorum counts both: `verify` warns then, and `witness_names` says how many names signed.

- If too few witnesses signed, the status is 14, and the message names those that did.
- The witnesses sign some time after the registration. Until then the status of
  `fetch-proof` is 6: try again later. With status 10 waiting does not help: there is no
  such entry, or the service gives no proofs.
- A classical signature (Ed25519) of the log or of a witness that is needed counts only
  with `--allow-classical-signatures`.
- No consistency proof is needed: the path leads to the root that the witnesses signed.

## Statements of others

`verify` checks ECDSA, Ed25519, ML-DSA, and RSA from 2048 bits (PS256, PS384, PS512 and
RS256). Two options are for what others make today:

- `--allow-classical-signatures`: most statements are signed with ECDSA or RSA.
- `--allow-nonconforming`: a statement that breaks a rule of RFC 9943, for example
  with no subject, or with its time in a CBOR tag, which RFC 8392 leaves out. The
  output names the rule, and `conforming` is `false`. `register` has no such option.

The key of the issuer comes from you, as always, or a certificate above that in the
statement: [Certificates](#certificates). `--allow-nonconforming` needs the key.

## Certificates

A service can know you by a certificate, in place of your key. `sign` puts it into
the statement, with those between it and the root:

```text
scitt-client sign --key issuer.pem --certificates chain.pem \
  --issuer https://you.example --subject urn:example:release:2.1 \
  --out release.statement release.tar.gz
scitt-client verify --statement release.statement --issuer-root root.pem \
  --file release.tar.gz --receipt release.receipt --service-key service.pem
```

- The first certificate in `chain.pem` is that of your key. It should have the issuer
  as a URI among its alternative names; without that you get a warning, and `verify`
  refuses the statement. **The certificates are public for ever**, with the names in
  them.
- `--issuer-root` takes the certificate that you trust, a root or an issuing one, or
  several in one file. With `--issuer-purpose OID` the issuer's certificate has to be
  for that purpose. Without it, an extended key usage has to have code signing if there
  is one.
- **The time that counts** is that of the registration, if a receipt that counts shows
  it: the earliest, if there are several. Without one it is now. The member
  `certificates` says which it was in `time_from`: `receipt` or `clock`.
- All certificates below the root have to be signed with ML-DSA (FIPS 204). With
  `--allow-classical-signatures`, ECDSA, Ed25519 and RSA count, too.
- Whether a certificate was revoked is not checked.

A wrong certificate ends with status 4 and `chain`, `certificate-time` or
`certificate-name`.

## For an AI agent

`mcp` is a server of the Model Context Protocol, on standard input and output. A program
with a language model starts it:

```text
scitt-client mcp --dir /srv/agent/downloads \
  --trust-issuer https://you.example /srv/agent/keys/issuer.pub \
  --service-key /srv/agent/keys/service.pem --url https://log.example
```

Its tools verify a statement, show what is in one, get an entry of the log, look for
entries, and show what the service says of itself. Which keys count is said here, and no
tool can change it. With `--allow-register` there is one more tool, which signs in your
name and registers **for ever**. [Tools for an AI agent](https://github.com/NormB/scitt-server/tree/main/docs/mcp)
has the set-up and the limits.

## Withdrawn keys

A service can replace a key, and can withdraw one that was stolen. A
scitt-server says so in a statement that its operator signed: each key is
`active`, `retired` or `withdrawn`. Retired means that the key signs no more;
its receipts are as good as before.

`fetch-keys --out service.pem` also saves that statement, byte for byte, as
`service.pem.keys-statement`. A key that the statement calls withdrawn, or does
not name, is not put into `service.pem`. A service that has no such statement
gets a warning and no second file. The same is true if the answer is not
`application/cose`.

Fetch the statement again from time to time, and check an old receipt against
it. `verify` needs no network:

```sh
scitt-client fetch-keys --url "$SERVICE" --out service-2.pem \
  --known-statement service.pem.keys-statement
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --receipt release.receipt --service-key service-2.pem \
  --keys-statement service-2.pem.keys-statement --operator-key operator.pem
```

If the key of the receipt was withdrawn since, the second command ends with
status 13, and says since when the key is in doubt.

| Option | What it does |
|---|---|
| `--keys-statement FILE` | A receipt under a withdrawn key proves no registration: the status is 13, whether you still have the key in the file of `--service-key` or not |
| `--operator-key PEM` | Checks that the operator signed the statement (ML-DSA, FIPS 204). The operator has to give you this key another way. **Without it, "active" and "retired" are only the word of the service, and prove nothing.** A withdrawal counts all the same |
| `--known-statement FILE` | A statement that you have from before, also for `fetch-keys`. One with a lower number is refused, and so is one that contradicts yours: an old one would hide a withdrawal. Without this option, or if the statement is the one that you have, the program says that it does not know whether it is the newest. If the number is higher, it says only that the statement is newer than yours |

- The operator says since when a key is in doubt. The time in the receipt is no
  evidence against that, because whoever has the key writes it, too.
- A fresh receipt settles it: `fetch-entry --statement`, or `register --resume
  /entries/<entry>`, with a service key that is not withdrawn. So does a [proof](#proofs-with-witnesses)
  that enough witnesses signed before that time.
- A statement that does not name the key of the receipt gives a warning: either
  the key is newer than the statement, or it is not a key of this log.
- If the receipt that comes is under a withdrawn key, `register` asks once more
  under each algorithm for which you gave another key: ML-DSA, and with
  `--allow-classical-receipt` the classical ones too. If none is good, nothing is
  saved and the status is 13. There may be an entry.
- If all your service keys that could sign the receipt are withdrawn, `register`
  sends nothing, and the status is 3.

## Output and exit status

Every command but `mcp` prints one JSON object on standard output, with `result`: `ok`
or `error`. An error also has `error`, a word, and `message`, a sentence that
goes to standard error too, and `help`, the address of a page that says what to do. If standard
error is a terminal, that address is there as well, in a line of its own after the sentence.
Characters outside ASCII are written as `\uXXXX`.
No private key is ever printed. A wrong command line gives a text and no JSON.

With `--text`, `register`, `fetch-entry`, `find` and `verify` print a few lines for people in place of the
JSON. For `find` that is a line for each entry. For the others the
first one says what is proven, such as `Signed, registered and not changed.`, and names what was
not checked because it was not given. If a check fails it is `NOT OK` with the word of `error`.
After it come what the statement is about, the service with its time in UTC, the thumbprints
of the keys, and all that is proven and not proven. The time is by the clock of the service, and
the name and the key of a service are there only if its receipt counts. The status is the same, and so is standard error. A script should read the JSON,
because a later version can word these lines in another way.

| Status | Meaning |
|---|---|
| 0 | Done. For `register`, `fetch-entry` and `verify`: everything that was asked for is proven |
| 1 | A file could not be read or written, or is there already, or the program of `--signer-command` gave no signature (`signer-command`) |
| 2 | The command line is wrong |
| 3 | An input is malformed or breaks a rule |
| 4 | A check failed: signature, receipt, subject, file or keys statement. If the keys statement is the reason, `register` sent nothing |
| 5 | The service refused the statement, or a receipt for it |
| 6 | The service accepted the statement, and no receipt came in time: `location` is for `--resume`. For `fetch-proof`: the entry is there, and its proof is not yet. `retry_after` has the seconds, if the service says them. For `find`: too few witnesses have signed the log yet (`no-witnessed-checkpoint`) |
| 7 | Nothing was registered now: no connection, none with ML-KEM, or the service is too busy |
| 8 | Unknown whether it is registered: the answer was lost, or `--resume` got none that says it. After `--resume`, `location` is for the next try |
| 9 | The service does not keep to the protocol, or for `find` it does not show its log (`not-offered`) |
| 10 | No receipt under the algorithm of `--algorithm`, or no proof: this says nothing about whether the statement is registered. For `fetch-entry`: no such entry (`no-entry`). For `find`: nothing fits (`no-match`, `not-all-read` if there is more to read, or `nothing-new` with `--since`) |
| 11 | Only `verify`: every check passed, and a signature that is needed is classical. `--allow-classical-signatures` lets it count |
| 12 | The statement **is** registered, and only a classical receipt came. It is checked and saved |
| 13 | Every signature that was checked verifies, and the receipt rests on a withdrawn key alone. That proves no registration, though there may be an entry |
| 14 | The log signed the checkpoint of the proof, and too few witnesses of `--witness-policy` did |

The members about the keys of the service:

| Member | In | Content |
|---|---|---|
| `keys_statement`; in `verify` the list `keys_statements` | `fetch-keys`, `verify`, `register`, `fetch-entry`, and `inspect` of such a statement | `null`, or what the statement says: `name` and `origin` of the log, `number`, `newness` (`unknown`, `same` as the one of `--known-statement`, or `newer`), `entry`, `algorithm`, `post_quantum`, `operator_key` (the thumbprint that it names), `operator_signature` (`verified` or `not-checked`), `receipt_keys`, and `skipped`, the number of keys with an algorithm that this version does not know |
| `receipt_keys` | `keys_statement` | For each key `type`, `thumbprint`, `post_quantum`, `algorithm`, `state`, and for a withdrawn one `in_doubt_since` (seconds since 1970) and `reason` |
| `service.key_state` | `register`, `fetch-entry`, and `verify` in each object of `receipts` | `state`, `in_doubt_since` and `reason` of the key that signed the receipt. `null` if the statement does not name it, or if none was given |
| `withdrawn_key`, `key_state` | `register` and `fetch-entry` with status 13 | The thumbprint of the key, and the same three members |
| `left_out`, `keys_statement_file` | `fetch-keys` | The keys that are not in the file, and the name of the second file or `null` |

`reason` is free text of whoever signed the statement. In a message it is in
quotation marks, with every control character written out. In `proven` and
`not_proven` the word `key-state` is about the state of the service's key, and
`newest-keys-statement` about how new the statement is.

A service can have several keys for receipts, for example one of ML-DSA-65 and
one of ES256 for others who know no ML-DSA. `--resume <location> --algorithm
es256 --allow-classical-receipt` asks for the receipt under the second. The file
of `--service-key` needs that key. A scitt-server has a second one only if its
operator made it; the end for any other algorithm is status 10.

After 8, a service that names its entries by the hash of the statement, as
scitt-server does, can be asked with `--resume /entries/<entry>`. The word
`entry` in the output is that hash.

## On the network

- `https` with TLS 1.3, a key exchange with ML-KEM and algorithms of NIST; the
  one other, X25519, is used only together with ML-KEM.
- The certificate of the service is checked against the authorities of the
  system, or against those in the file of `--ca` only. The `ca.pem` that `scitt-server
  cert create` made goes there. The file can have several, for example the old one
  and the next one while a service changes its certificate.
- `http` is refused. `--allow-http` takes it for a service on this machine only: a
  loopback address, or `localhost` if every address of that name is one. The name
  is looked up once, and the connection goes to the address that was checked.
  Each call then gives a warning. While the service is down, any local program can
  take its port and answer in its place. A container network or an SSH tunnel can
  also make another machine look like this one.
- No redirect is followed. An answer is read up to 65,537 bytes, a key set and a
  keys statement up to 4,194,305. All requests of `register` together take 60 seconds
  at most, or what `--timeout` says; `fetch-keys` sends two, of at most 30 each.
- One request at a time; at most 4 that send the statement and 16 that ask for
  the receipt.

## Not in this version

Proxies (the variables such as `HTTPS_PROXY` are
ignored), access tokens, encrypted private keys, and the
older protocol of scitt-ccf-ledger. The library [`scitt`](https://crates.io/crates/scitt) has
some of these.

## The library

`Client` sends the requests that `scitt::client` asks for, and gives back a
receipt only after it was checked. It blocks the calling thread. Its `Settings`
have the same defaults as the command. `Client::get` fetches a statement, a receipt or a checkpoint, unchecked. `Client::fetch_keys_statement` gives back
the signed statement as bytes, and `Settings::withdrawn_keys` takes the withdrawn
keys. Only the command reads what the statement says.

```toml
[dependencies]
scitt-client = { version = "0.7.0", default-features = false, features = ["aws-lc"] }
```

Without the default features `cli` and `mcp` the command and its dependencies are left
out. `mcp` is the command of that name, and needs `cli`.

HTTP comes from [ureq](https://crates.io/crates/ureq): it is small and
blocking, has regular releases and the licenses MIT and Apache-2.0, and takes
the TLS algorithms and authorities that it is given. Of the others,
`reqwest` and `hyper` need an asynchronous runtime, `minreq` is smaller and
does not let its caller choose those two, and `attohttpc` is under the
MPL-2.0. TLS comes from [rustls](https://crates.io/crates/rustls).

## Cryptography

A build has one cryptographic library, for the signatures and for TLS:

- [AWS-LC](https://crates.io/crates/aws-lc-rs), with the default feature
  `aws-lc`, or
- the [OpenSSL](https://openssl-library.org/) of the system, 3.5 or later, with
  the feature `openssl`:

  ```sh
  cargo install --locked scitt-client@0.7.0 \
    --no-default-features --features mcp,openssl
  ```

With both features or none the build stops. The connection to OpenSSL's TLS
algorithms is [rustls-openssl](https://crates.io/crates/rustls-openssl). It has
X25519MLKEM768 only of the three key exchanges above. Using
a library that also exists in a validated form does not make this program
validated: it is not, under FIPS 140-3 or anything else.

## Standing

The library, the options, the exit statuses and the JSON output follow Cargo's rules for
0.x: a change that breaks a caller needs the next 0.x version. New members of the output and new
statuses can come before that. No independent audit has been made.

Independent open-source software, not a product of the IETF. The rules that it
follows are in the
[specification](https://github.com/NormB/scitt-server/blob/main/docs/spec.md),
sections 7 and 20.

[AI_POLICY.md](https://github.com/NormB/scitt-server/blob/main/AI_POLICY.md) says how
AI coding agents take part in the work.

Minimum Rust version: 1.85. License: MIT or Apache-2.0, at your choice.
