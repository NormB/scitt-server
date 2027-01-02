# Changelog

Changes that somebody who uses the project would notice. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions will
follow [Semantic Versioning](https://semver.org/). Each crate has its own
versions. An entry says what changed, then the effect, what to do, the limits and
where to read more. The section scitt-server 0.1.0-alpha.2 and those below it have
an older, shorter form.

## [Unreleased]

### Added

- **`scitt-server`: a GitHub Action keeps a log of your releases, without a server.**
  - Effect: The log is a branch of your repository. Each release gets a signed list with its receipt, which users check offline.
  - Do: Run `release_log.py new` once, and add a job.
  - Limit: Until somebody from outside follows the log, it is your own word. Witnesses cannot sign it yet.
  - Docs: [A log for your releases](https://scitt-server.com/docs/release-log/)

## [scitt-client 0.7.0] - 2027-01-02

### Added

- **`scitt-client`: `verify --subject` compares what a statement is about.**
  - Was: A statement about an older release passed every check, and only a person could see it in the output.
  - Effect: Another subject ends with status 4 and `subject`. Without the option, `not_proven` and the first line of `--text` say so.
  - Do: Give the name and version that you wanted. A script that compares all of `not_proven` sees the new word `wanted-subject`.
  - Docs: [The JSON and the exit statuses](crates/scitt-client/README.md#output-and-exit-status)

## [scitt-client 0.6.0] - 2027-01-01

### Added

- **`scitt-client`: `list close` makes, signs and registers the next list, for a timer.**
  - Was: It took four commands, and you had to count the lists yourself.
  - Effect: It counts them in a directory. A list that the service did not take is sent again by the next run.
  - Do: If `closed` has a number, do not list these files again, also if the status is not 0.
  - Limit: A disk image that is put back is not noticed, and a number can then be signed twice.
  - Docs: [Many files in one statement](crates/scitt-client/README.md#many-files-in-one-statement)
- **`scitt-client`: each release has the program for macOS too.**
  - Was: On macOS it had to be compiled.
  - Effect: One archive for Apple silicon and one for Intel, for macOS 11 and later, with checksums and attestation.
  - Limit: Apple has not signed it. A browser marks the file, and macOS then asks before it runs. `curl` does not.

### Fixed

- **`docs/lists/check-proof.sh` refused good proofs on macOS and Alpine Linux.**
  - Was: It said `NOT OK: the path does not lead to what was signed`, because `grep` there has a limit of 255.
  - Do: Take the new script, and check again what it refused there. It never accepted a wrong proof for this.

## [scitt-client 0.5.1] - 2027-01-01

### Changed

- **`scitt-client`: `sign` and `list sign` warn of a UUID that tells when it was made.**
  - Was: Such a UUID was signed without a word. For a call it says when that began.
  - Effect: `warnings` has a text for versions 1, 6, 7 and 8. The statement is signed, and the exit status stays.
  - Do: Take a UUID of version 4 for a call. For a release any version is fine.
  - Limit: Only UUIDs with hyphens are found, and no other form of a time.
- **`scitt-client`: `register` warns of a subject that looks personal or holds a time.**
  - Was: Only `sign` looked at it, and other programs sign statements too.
  - Effect: `warnings` has a text for each. The statement is sent, and the exit status stays.
  - Do: Look at the first one before you register many: an entry is for ever.
- **`scitt-client`: the tool of `mcp` that registers has `warnings` in its result.**
  - Effect: It has the same text, and the tool tells the agent beforehand which UUID to take.

## [scitt-server 0.5.0] - 2027-01-01

### Changed

- **`scitt-server`: breaking: a log with an entry from the future registers nothing.**
  - Was: New entries got the time of that entry, for as long as the clock was behind it.
  - Effect: At more than an hour new statements get 503 `read-only`, and `policy apply` and the like fail. Receipts are given.
  - Do: Before the update run `scitt-server verify` and look for `TIMES`. Then put the clock right, make a new log, or give `--allow-wrong-times`.
  - Limit: With the option each new entry has the wrong time, and certificates are checked against it.
  - Docs: [The clock](crates/scitt-server/README.md#how-much-it-handles)

### Added

- **`scitt-server`: `try DIRECTORY` makes a log to try and runs it, with one command.**
  - Effect: Key, certificate and log are in one new directory. It prints the commands to sign, register and check a first file.
  - Limit: It is for this machine only. The name of the log and each receipt say that it is one to try.
- **`scitt-server`: `backup --keep N` keeps the last N copies and deletes older ones.**
  - Was: Each copy needed a new directory, and nothing deleted one, so a timer could fill the disk.
  - Effect: It names each copy by its time, checks it, and only then deletes.
  - Do: Give a directory for all copies with `--out`.
  - Limit: Copies of another log, made without `--keep`, with other files, or with entries that the new one lacks stay. It says which.
- **`scitt-server`: the help of `init`, `serve` and `backup` has an example.**
  - Effect: Each error that ends a command names the page that says what to do.

## [scitt-client 0.5.0] - 2027-01-01

### Added

- **`scitt-client`: `find --since N` shows what is new, for a timer.**
  - Effect: `next_since` of the output is the number for the next run. Status 10 says that nothing new fits, 4 that entries are gone or changed.
  - Do: Look for your own name as issuer: an entry that you did not make means that somebody else has your key.
  - Docs: [Entries of a log](crates/scitt-client/README.md#entries-of-a-log)
- **`scitt-client`: `list` puts many files in one statement, each checked alone and removable.**
  - Effect: One entry for thousands of files. `list prove` writes the proof for one, and `verify --list-proof` checks it without a network.
  - Do: Keep the list: without it there are no new proofs. `list remove` takes a file out, and the others stay good.
  - Limit: A removed line proves no deletion. `list check` cannot see that the newest list of a series is missing.
  - Docs: [Many files in one statement](crates/scitt-client/README.md#many-files-in-one-statement)

## [scitt 0.3.0] - 2027-01-01

### Added

- **`scitt`: lists of files and random numbers, with the features `list` and `signer`.**
  - Effect: `list::List` is the tree over the lines, `list::Proof` shows one file, `list::Series` finds gaps. `signer::random` gives 32 bytes.
  - Limit: The feature `list` is off by default.
  - Docs: [Specification](docs/spec.md#24-many-files-in-one-statement)

## [scitt-conformance 0.1.0] - 2027-01-01

### Added

- **`scitt-conformance`: a new program tests any transparency service against RFC 10103.**
  - Effect: 39 checks, each with its section and MUST or SHOULD, as text and JSON, with an exit status for CI.
  - Do: Give it a statement or an issuer key that the service accepts. It makes one entry, or two after a 202.
  - Limit: An `http` URL needs `--allow-http`.
  - Docs: [Conformance](crates/scitt-conformance/README.md)

## [scitt-server 0.4.1] - 2026-12-31

### Changed

- **`scitt-server`: a `--tls-cert` file with two certificates serves both.**
  - Was: Only the first one was served, without a word. `cert create` of sipnab and vcon-server writes such files.
  - Effect: With both keys in the file of `--tls-key`, clients that offer ML-DSA (FIPS 204) get that certificate, the others the classical one.
  - Do: Before the update, give clients the authority of the ML-DSA certificate.
  - Docs: [Certificates](crates/scitt-server/README.md#certificates)
- **`scitt-server`: a certificate without its key, or a key without its certificate, is told.**
  - Effect: Each start says `CERTIFICATE WITHOUT A KEY` or `KEY WITHOUT A CERTIFICATE`, and goes on without it.
  - Do: Add what is missing to its file, or take the other one out.
- **`scitt-server`: key exchanges have the names of RFC 10024 in messages.**
  - Effect: A refused TLS client is told with `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, which began with a small letter before.
  - Do: Change a search of the log for the old names.
- **`scitt-server`: nothing is registered while the clock is far ahead of the log.**
  - Was: One entry with a wrong year gave every later entry that year, for good.
  - Effect: At more than 31 days new statements get 503 `read-only`, and `policy apply` and the like end with an error. Receipts are given.
  - Do: After the update look at the time in the line `CLOCK TAKEN`. If the service was off that long later, start it once with `--confirm-clock`.
  - Limit: A quiet log with another form of checkpoint key, or a backup, needs that option after the update. Errors under 31 days are not found.
  - Docs: [The clock](crates/scitt-server/README.md#how-much-it-handles)
- **`scitt-server`: a log that is read-only asks clients to come again after a minute.**
  - Was: `Retry-After` was 1 second, for as long as it lasted.
  - Effect: It is 60. While the witnesses are asked at a start it stays 1.
- **`scitt-server`: `policy sign`, `keys sign` and `override sign` refuse a clock from before this release.**
  - Effect: `apply` refuses a change that was signed more than 31 days after its own clock: that time is in the entry for good.
- **`scitt-server`: `scitt_read_only` has the reason `clock` too.**
  - Effect: It is 1 while the clock is too far ahead. The journal says when this begins and when it ends.
- **`scitt-server`: a log with entries from the future is told each day.**
  - Was: Only the start said it, and a metric.
  - Effect: `verify` counts entries over an hour ahead of the clock, and stays `ok`. The service still registers, with the time of the newest entry.
  - Limit: From 0.5.0 on such a log registers only with an option that says so.
- **`scitt-server`: `init` prints the time of the first entry.**
  - Effect: It refuses a clock from before this release, and one ten years after it without `--confirm-clock`.
- **`scitt-server`: the journal says when a full disk stops the registration.**
  - Was: Only the answer 503 and the metric `scitt_read_only` said it.
  - Effect: A line with `READ-ONLY` names the disk and its free space, and another one tells the end.
- **`scitt-server`: the journal says whose statements are refused, and why.**
  - Was: Only the client saw the reason, and a metric had the number.
  - Effect: A line with `REFUSED` for each issuer and reason, at most once a minute, with the number. Unknown issuers are never named.
- **`scitt-server`: the refusal of an unknown `kid` says what it has to be.**
  - Effect: It is the thumbprint of the key by RFC 9679. The first word of the answer stays `key`.

## [scitt-client 0.4.1] - 2026-12-31

### Changed

- **`scitt-client`: with `--text` people see the service, the time and the keys.**
  - Was: Only the JSON had them, and the time in seconds since 1970.
  - Effect: `verify`, `register` and `fetch-entry` print the name of the service, its time in UTC, and the thumbprints of both keys.
- **`scitt-client`: the JSON of `verify` has the member `issuer_key`.**
  - Effect: It is the key under which the statement verified, as `type`, `thumbprint` and `post_quantum`.
- **`scitt-client`: `register`, `fetch-entry` and `verify` warn of a receipt from the future.**
  - Effect: The warning comes from one hour on, and has both times. The result and the exit status stay as they were.
- **`scitt-client`: `sign` refuses a content type with `scitt-list`.**
  - Effect: The status is 3 with the word `content-type`, and the tools of `mcp` refuse it too. It is kept for lists of files, from 0.5.0.
  - Do: Give the file another content type, such as `text/plain`.

## [scitt-server 0.4.0] - 2026-12-29

### Changed

- **`scitt-server`: breaking: the first `follow` converts a copy, and 0.3.0 cannot read it then.**
  - Was: A copy had format 1, without the digests of its entries. It has format 2 now.
  - Effect: `follow` says it once. A log does not change. The other commands read both formats and change nothing.
  - Do: Keep the old directory if you may go back, or make a new copy with 0.3.0 then.
  - Docs: [Before you upgrade](crates/scitt-server/README.md#before-you-upgrade-to-04)

### Added

- **`scitt-server`: the HTTP interface has a description for programs, in OpenAPI 3.1.**
  - Effect: `contract/openapi.json` has each address with its methods, statuses, media types, headers and the words of its errors.
  - Limit: The bodies are COSE and CBOR, which a JSON schema cannot describe. The service does not give out the file.
  - Docs: [contract/openapi.json](contract/openapi.json)
- **`scitt-server`: `search` finds the entries about a file, by `--file` or `--digest`.**
  - Effect: You see at once, without a network, whether your copy of a log has something about a file.
  - Do: Run `follow` once before. It adds the digests to a copy that 0.3.0 made.
  - Docs: [Copies of a log](crates/scitt-server/README.md#copies-of-a-log)

## [scitt-client 0.4.0] - 2026-12-29

### Added

- **`scitt-client`: `fetch-entry` gets an entry of a log with a new receipt.**
  - Was: `register --resume` fetched a receipt, and only for a statement that you had.
  - Effect: One file has the statement and its receipt. It is saved only if the receipt verifies under your key.
  - Limit: The signature of the issuer is not checked: `verify` does it. Another service need not give out its statements.
  - Docs: [Entries of a log](crates/scitt-client/README.md#entries-of-a-log)
- **`scitt-client`: `find` looks in a log for an issuer, a subject or a file.**
  - Effect: It reads the public files of the log and compares on your machine. The service does not learn what you look for.
  - Do: It reads the newest 4,096 entries. `--newest N` and `--all` read more, and `--before N` goes on from there.
  - Limit: Nothing that it finds is checked. No match does not prove that there is no entry. It needs a scitt-server.
  - Docs: [Entries of a log](crates/scitt-client/README.md#entries-of-a-log)
- **`scitt-client`: the search tool of `mcp` also takes a file or a digest.**
  - Effect: `scitt_find_entries` finds the entries about a file below a directory of `--dir`. The file itself is not sent.
  - Docs: [Tools for an AI agent](docs/mcp/README.md#the-tools)

## [scitt-server 0.3.0] - 2026-12-28

### Added

- **`scitt-server`: `--subject-prefix NAME PREFIX` says which subjects an issuer may use.**
  - Was: The policy could say it, but only if you edited its JSON by hand.
  - Effect: `init` and `policy next` write it. Another subject of that issuer gets 400 and `subject`, as before.
  - Limit: A policy without it means what it meant: every subject. `policy next` only adds; to take one away, edit `sub_prefixes`.
  - Docs: [Subjects of an issuer](crates/scitt-server/README.md#subjects-of-an-issuer)

### Fixed

- **`scitt-server`: a log that this user may not read is no longer called missing.**
  - Was: It said "there is no log here", or only that the database cannot be opened.
  - Effect: The message names the file or directory, its owner and mode, and the user of the program. Also for keys and certificates.

## [scitt-client 0.3.0] - 2026-12-28

### Added

- **`scitt-client`: `register` and `verify` have `--text`, a few lines for people.**
  - Effect: The first line says what is proven, such as `Signed, registered and not changed.`, and names what was not checked.
  - Limit: A script should read the JSON: a later version can word these lines in another way.
  - Docs: [Output and exit status](crates/scitt-client/README.md#output-and-exit-status)
- **`scitt-client`: an error says where its help is.**
  - Effect: The JSON of an error has `help`, the address of a page. At a terminal it is also a line after the sentence.
  - Docs: [Output and exit status](crates/scitt-client/README.md#output-and-exit-status)
- **`scitt-client`: the help of `sign`, `register` and `verify` ends with an example.**
  - Effect: It also has the exit statuses that matter for the command.

### Changed

- **`scitt-client`: breaking: `sign` refuses subjects that look like personal numbers or addresses.**
  - Was: A telephone number, an email or a SIP address as the subject was signed without a word.
  - Effect: `sign` ends with status 3 and `personal-subject`. The tool of `mcp` that registers refuses it, too.
  - Do: Look for such subjects first: [Before you upgrade](crates/scitt-client/README.md#before-you-upgrade-to-03). Take others, or give `--allow-personal-subject` to `sign` and to `mcp`.
  - Limit: This is a guess by the form. It finds no names, and refuses some harmless ones, such as a bare number of 10 digits.
  - Docs: [Commands](crates/scitt-client/README.md#commands)

## [scitt-server 0.2.2] - 2026-12-28

This release contains security fixes. Install it.

### Fixed

- **`scitt-server`: a signal to stop right after "listening on" is no longer lost.**
  - Was: On a busy machine the service could go on, and only a second SIGTERM or SIGINT ended it.
- **`scitt-server`: it says "listening on" once the certificates are read.**
  - Was: With a file that could not be read, it said so and then ended.
- **`scitt-server`: `init` prints a start line with `FILE` for certificate and key.**
  - Was: It named `cert.pem` and `key.pem`, which were not there.

## [scitt-client 0.2.2] - 2026-12-28

### Fixed

- **`scitt-client`: `register` says that nothing was sent if there was no connection.**
  - Was: For an unknown name or a host that cannot be reached, it said that the statement may be registered, with status 8.
  - Effect: The status is 7 and the word `no-connection`, as for a closed port. The message names the host.
  - Docs: [Output and exit status](crates/scitt-client/README.md#output-and-exit-status)
- **`scitt-client`: a public key given to `--key` is called one.**
  - Was: The first message was about who may read the file.

## [scitt-server 0.2.1] - 2026-12-24

### Changed

- **`scitt-server`: messages name the file or option and the kind of fault.**
  - Effect: A PEM file that cannot be read is named, and a fault in JSON has its line and column.

## [scitt-client 0.2.1] - 2026-12-24

### Changed

- **`scitt-client`: messages name the file or option and the kind of fault.**
  - Effect: A PEM file that cannot be read is named, and a fault in JSON has its line and column.

## [scitt-server 0.2.0] - 2026-12-24

### Changed

- **`scitt-server`: breaking: the first start converts the log, and 0.1.0 cannot open it any more.**
  - Effect: The first `serve`, or the first command that changes the log, converts a log of 0.1.0 at once. Commands that read take both formats.
  - Do: Run `scitt-server backup` before. Only that copy opens in 0.1.0 again, and only until the log has a new entry.
  - Limit: A log that is read-only because nothing confirms it is not converted.
  - Docs: [Versions](crates/scitt-server/README.md#versions)
- **`scitt-server`: breaking: `serve` and `witness serve` need a certificate, on loopback too.**
  - Was: Without one they spoke plain HTTP on a loopback address.
  - Effect: `--plain-http` allows a loopback address, and warns at each start. The default port is 8443, not 8080.
  - Do: Give `--tls-cert` and `--tls-key`. Behind a proxy, add `--plain-http --listen 127.0.0.1:8080`.
  - Limit: `--insecure-plain-http-on-network` is still enough for any address, as in a container.
  - Docs: [Decision D22](docs/decisions.md)
- **`scitt-server`: breaking: `init --url` takes `http` only with `--allow-http`.**
  - Was: Any `http` address was taken. In the library, `Setup::allow_http` allows it.
  - Effect: Only `localhost` and loopback addresses are taken. A log made before opens as it is.
  - Do: Serve a log with an `http` address with `--plain-http`: the address stays in its answers. For `https`, make a new log.
- **`scitt-server`: breaking: a witness asks logs over `http` only with `--allow-http-to-logs`.**
  - Was: A loopback address needed no option.
  - Effect: `witness serve` ends if the file of logs has an `http` URL.
- **`scitt-server`: breaking: in the library, plain HTTP has to be named in `Options`.**
  - Was: `serve` without `tls` spoke plain HTTP on any address.
  - Effect: It is an error. So is a listener for `metrics` that is not on a loopback address.
  - Do: Set `Options::tls`, `plain_http` for a loopback address, or `insecure_plain_http_on_network`.
- **`scitt-server`: signals work while a service starts, which can take long.**
  - Was: A SIGHUP during the check of the log ended the program. As the first process of a container it ignored SIGTERM.
  - Effect: A SIGHUP no longer ends it, and SIGTERM and SIGINT end it with status 0. The library has `Options::ready`.
- **`scitt-server`: `/tlog/1/checkpoint` waits for the witnesses that the policy names.**
  - Effect: It is 404 until enough have signed one. Without witnesses in the policy it stays the newest.
  - Do: Read `/tlog/1/checkpoint/newest` for the newest of all.
- **`scitt-server`: in the library, `apply` takes a `WitnessAccess`.**
  - Effect: `Service::read_only` returns a `String`, because a witness can change it while the service runs.
  - Do: Pass `&WitnessAccess::default()` for a log without witnesses.
- **`scitt-server`: in the library, `Registered::receipt` returns an `Option`.**
  - Effect: It is `None` while the receipt waits for witnesses. Without `receipt_after_quorum` in the policy it is always there.
  - Do: Without `serve`, call `Service::send_checkpoint`, and then `Service::receipt`.
- **`scitt-server verify` checks the stored signatures of witnesses.**
  - Effect: One that does not verify is an error, if the policy in force names the witness.
- **`scitt-server serve`: 4,096 connections and 4,096 waiting requests, in place of 256 and 128.**
  - Effect: Thousands of clients get their answers, where most got 503. Requests no longer wait for each other to read, prove or sign.
  - Do: Set others with `--max-connections` and `--max-waiting`.
  - Docs: [Capacity](docs/capacity.md)
- **`scitt-server serve`: a start no longer reads the whole log.**
  - Was: Every entry was compared first, which took minutes for a long log.
  - Effect: The newest 65,536 are. The others follow while it runs, and damage stops the service.
  - Limit: The first start after 0.1.0, after `restore` or from a `backup` compares everything first, which can take minutes for a long log.
  - Do: `--check-all` compares all of them first, as before. Watch `scitt_unchecked_entries`.
  - Docs: [How much it handles](crates/scitt-server/README.md#how-much-it-handles)
- **`scitt-server`: a program built for musl has the allocator mimalloc.**
  - Effect: With that of musl some requests took more than twice the processor time.
  - Limit: A program that only uses the library keeps its own allocator.
- **`scitt-server verify`: it uses all processors.**
  - Effect: One million entries took 19 to 22 seconds in place of 85 to 102.
  - Docs: [Capacity](docs/capacity.md)
- **`scitt-server`: in the library, `sign_change` takes any `Signer`.**
  - Was: It took a `SigningKey`. That still works.
  - Effect: The signature is checked before it is given back.

### Added

- **`scitt-server`: `/entries/{id}/tlog-proof` answers with a proof file.**
  - Effect: It is for the checkpoint that the witnesses signed. Before that the status is 204, for an unknown entry 404.
  - Docs: [Witnesses of the log](crates/scitt-server/README.md#witnesses-of-the-log)
- **`scitt-server`: witnesses sign the checkpoints of a log.**
  - Effect: `--witnesses` of `init` and `policy next` names them. `serve` sends them each new checkpoint and stores the signatures it has checked.
  - Limit: Receipts wait for them only if the policy says so.
  - Docs: [Witnesses of the log](crates/scitt-server/README.md#witnesses-of-the-log)
- **`scitt-server` and `scitt-client`: each release has programs that need no compiler.**
  - Effect: Static ones for Linux on x86_64 and aarch64, with checksums, an attestation and an SBOM.
  - Limit: On other systems, such as macOS, `cargo install` stays the way.
  - Docs: [Without a compiler](crates/scitt-server/README.md#without-a-compiler)
- **`scitt-server`: a container image, `ghcr.io/normb/scitt-server`.**
  - Effect: For amd64 and arm64, without a shell, not as root, and with a health check. It works with a read-only file system and no capabilities.
  - Do: Give `serve` the option `--metrics 127.0.0.1:9090`, which the health check asks.
  - Limit: There is no tag `latest`.
  - Docs: [Without a compiler](crates/scitt-server/README.md#without-a-compiler)
- **`scitt-server`: hardened systemd units for a log and for a witness.**
  - Effect: They are in the archive and in `packaging/systemd`. systemd is told when the service answers (`Type=notify`).
  - Docs: [Without a compiler](crates/scitt-server/README.md#without-a-compiler)
- **`scitt-server follow` keeps a copy of a log and checks every entry.**
  - Effect: It ends with status 4 if the log shows two versions of itself, and keeps both checkpoints. A run that was killed goes on.
  - Limit: The time of an entry is what the operator says.
  - Docs: [Copies of a log](crates/scitt-server/README.md#copies-of-a-log)
- **`scitt-server follow --watch-issuer` reports what is logged in the name of an issuer.**
  - Effect: One line of JSON for each new entry, and exit status 5. `--watch-subject` does the same for subjects.
- **`scitt-server search` finds entries of a copy by issuer, subject or identifier.**
  - Effect: It needs no network, and says how new the copy is.
- **`scitt-server export` writes a log as files that any web server can serve.**
  - Effect: The paths are those of the service. A second run writes only what is new.
  - Limit: If the policy names witnesses, entries that too few of them have signed are not in it yet.
- **`scitt-server verify --from` checks a log from public data only.**
  - Effect: It takes the address of a service, an export or a copy.
  - Do: Give `--checkpoint-key`. Without it the result shows only that the log agrees with itself.
- **`scitt-server restore` gives a log its lost entries back.**
  - Effect: They come from a copy, an export or a service, and each is checked. It can also make a lost database again.
  - Limit: The log goes on only if its anchor file or a witness knows no newer state.
  - Docs: [Get lost entries back](crates/scitt-server/README.md#get-lost-entries-back)
- **`scitt-server`: `scitt_metrics_read_errors_total` counts numbers of the metrics that could not be read.**
  - Effect: It is 0 in a healthy log. Such a number is missing from the metrics.
- **`scitt-server`: a policy can let receipts wait for the witnesses.**
  - Effect: With `--receipt-after-quorum true`, `POST /entries` answers 202, and the receipt comes once enough witnesses have signed a checkpoint with the entry.
  - Do: Set an alarm on `scitt_receipts_waiting_seconds`: while signatures are missing, no new statement gets a receipt.
  - Limit: On a busy log a receipt takes about ten seconds. The default stays false.
  - Docs: [Receipts that wait for witnesses](crates/scitt-server/README.md#receipts-that-wait-for-witnesses)
- **`scitt-server`: a witness that knows a newer state stops an older copy.**
  - Effect: Each start asks the witnesses, for ten seconds at most. If one shows what the log signed and does not have, nothing is registered.
  - Do: Keep the anchor file on another disk all the same.
  - Limit: If that file is lost, a quorum of witnesses has to confirm the log, or an operator signs an override.
  - Docs: [Witnesses of the log](crates/scitt-server/README.md#witnesses-of-the-log)
- **`scitt-server`: metrics for each witness, and a warning if signatures are missing.**
  - Effect: `scitt_cosignature_size`, `scitt_cosignature_timestamp_seconds` and `scitt_quorum_missing_seconds` are there if the policy names witnesses.
- **`scitt-server`: the public keys of the operators are in a file to hand out.**
  - Effect: `init` and each start write `operator-public-key.pem`, for `scitt-client verify --operator-key`. `policy operator-keys` prints the same.
  - Do: Start an older log once with this version, or use the command.
  - Docs: [Keys](crates/scitt-server/README.md#keys)
- **`scitt-client` and `scitt-server`: sign with a key in a KMS, HSM or smart card.**
  - Effect: `--signer-command` starts a program that gets the bytes and gives the signature. It works for `sign`, `policy sign`, `keys sign` and `override sign`.
  - Do: Write such a program, or take an example. Give its public key as `--public-key`: every signature is checked with it.
  - Limit: The keys of the service for receipts and checkpoints stay in files. The examples for cloud services were not run against them.
  - Docs: [Signers](docs/signers/README.md)
- **`scitt-server`: `cert create` makes certificates for a first try.**
  - Effect: `cert create --name localhost --dir ./tls` writes one with ML-DSA-65 (FIPS 204), a classical one, their keys, and `ca.pem` for the `--ca` of clients.
  - Limit: Nobody else trusts them. A public service needs a certificate of a public authority.
  - Docs: [Certificates](crates/scitt-server/README.md#certificates)
- **`scitt-server`: a certificate with ML-DSA (FIPS 204) beside the classical one.**
  - Effect: `--tls-cert` and `--tls-key` can be there twice. Clients that offer ML-DSA get that certificate, the others the classical one.
  - Do: First give its authority to every client. One that offers ML-DSA and does not trust it can no longer connect.
  - Limit: ML-DSA in TLS has no RFC yet, only draft-ietf-tls-mldsa.
  - Docs: [Certificates](crates/scitt-server/README.md#certificates)
- **`scitt-client`, `scitt-server`, `scitt-conformance`: demand a post-quantum certificate.**
  - Effect: With `--require-post-quantum-certificate`, for the server's own connections `-of-log`, `-of-logs` or `-of-witnesses`, nothing is sent to a server without ML-DSA.
  - Limit: Off by default. Without it, trusting a classical authority too leaves room for whoever can break its signatures.
  - Docs: [Certificates](crates/scitt-server/README.md#certificates)
- **`scitt-server`: a warning before a certificate of the service ends.**
  - Effect: From 14 days before, each start, each SIGHUP and each day say so. `scitt_tls_certificate_end_timestamp_seconds` in the metrics is the end of each.
- **`scitt-server serve`: requests are limited by address, and new entries by issuer.**
  - Effect: Over 12000 requests a minute from an address, or 6000 new entries of an issuer, the answer is 429 with `Retry-After`.
  - Do: Set your own with `--requests-per-minute` and `--entries-per-minute`, also for one network or issuer, or `none`. Name your proxies with `--trusted-proxy`.
  - Limit: Without a named proxy, requests from the same machine are not limited by address. A flood from many addresses is not stopped.
  - Docs: [Limits for clients](crates/scitt-server/README.md#limits-for-clients)
- **`scitt-server`: the connections of a log or a witness are limited by address.**
  - Effect: One address can have a quarter of them. One more is closed without an answer. `serve` and `witness serve` have the same options.
  - Do: Set another number with `--connections-per-address`, or `none`. Name your proxies with `--trusted-proxy`.
  - Limit: An IPv6 /64 counts as one address, a larger network as many.
  - Docs: [Limits for clients](crates/scitt-server/README.md#limits-for-clients)
- **`scitt-server`: the policy can name an issuer by a root certificate.**
  - Effect: With `--issuer-root`, a statement registers if its certificates lead to that root, are valid and name the issuer.
  - Limit: Certificates need ML-DSA (FIPS 204), unless `--classical-issuer-root` allows others. Older versions refuse such a policy. Any authority below the root can name the issuer.
  - Docs: [Certificates of issuers](crates/scitt-server/README.md#certificates-of-issuers)

## [scitt-client 0.2.0] - 2026-12-24

### Changed

- **`scitt-client verify`: breaking: a classical signature no longer counts by itself.**
  - Was: Without `--require-post-quantum`, `verify` ended with status 0 for ES256 and others.
  - Effect: It ends with status 11, for the issuer and for a receipt that is needed.
  - Do: Give `--allow-classical-signatures` where you accept them. Leave out `--require-post-quantum`, which does nothing now.
  - Docs: [Post-quantum](crates/scitt-client/README.md#post-quantum)
- **`scitt-client`: breaking: an `http` URL needs `--allow-http`, for this machine too.**
  - Was: A loopback address needed no option, and `localhost` was refused.
  - Effect: Each call warns. `localhost` is taken if all its addresses are loopback ones. In the library, `Settings::allow_http` allows it.
  - Do: Use `https`, with `--ca` for a certificate of your own.
- **`scitt-client verify`: breaking: the output has a list of receipts.**
  - Was: `service` and `keys_statement` were one object each.
  - Do: Read `receipts[0].service` and `keys_statements[0]`. `register` still has the old members.
  - Docs: [Statements with receipts](crates/scitt-client/README.md#statements-with-receipts)
- **`scitt-client`: `mcp` is a new default feature, and `cli` turns on `scitt/ccf`.**
  - Effect: The command reads receipts of scitt-ccf-ledger, and has `rustix` as a new dependency. The library alone needs neither.
  - Do: Build without `mcp` with `--no-default-features --features aws-lc,cli`.
- **`scitt-client verify`: receipts inside a statement are read, and a wrong one fails.**
  - Effect: With a service key, the status is 4 for a wrong receipt of that service, also beside a good one.

### Added

- **`scitt-client fetch-proof`: one file shows that a statement is in a log that witnesses signed.**
  - Effect: `verify --proof` checks it without a network, by a `--witness-policy` of yours. Status 14 is a quorum that is not reached.
  - Do: Choose the witnesses yourself. `fetch-witness-policy` shows those that the log proposes, and refuses an older policy than yours.
  - Limit: A witness says nothing about entries, policy or times. `witnesses_for_a_second_log` tells how many dishonest ones hide a second log.
  - Docs: [Proofs with witnesses](crates/scitt-client/README.md#proofs-with-witnesses)
- **`scitt-client`: a proof from before the doubt settles a receipt under a withdrawn key.**
  - Effect: `verify` ends with status 0 and not 13, if enough witnesses signed before that time.
- **`scitt-client`: the library fetches proofs and the signed policy.**
  - Effect: `Client::fetch_log_proof` and `fetch_policy_statement` are new, and `Error` has three more variants for them.
- **`scitt-client mcp`: an AI agent can check and register statements.**
  - Effect: A server for the Model Context Protocol with five tools that read. Trusted keys and certificates come from you, at the start.
  - Do: Give `--allow-register` only if the agent may sign in your name. It has limits for subjects and entries.
  - Limit: An entry is for ever. A search shows the newest part of a log, unchecked.
  - Docs: [Tools for an AI agent](docs/mcp/README.md)
- **`scitt-client`: `Client::get` fetches a statement, a receipt or a checkpoint.**
  - Effect: `Resource` names what to fetch. Nothing in the answer is checked. `Error` has `Status`, `TooLong` and `EntryId` for it.
- **`scitt-server` and `scitt-client`: each release has programs that need no compiler.**
  - Effect: Static ones for Linux on x86_64 and aarch64, with checksums, an attestation and an SBOM.
  - Limit: On other systems, such as macOS, `cargo install` stays the way.
  - Docs: [Without a compiler](crates/scitt-server/README.md#without-a-compiler)
- **`scitt-client` and `scitt-server`: sign with a key in a KMS, HSM or smart card.**
  - Effect: `--signer-command` starts a program that gets the bytes and gives the signature. It works for `sign`, `policy sign`, `keys sign` and `override sign`.
  - Do: Write such a program, or take an example. Give its public key as `--public-key`: every signature is checked with it.
  - Limit: The keys of the service for receipts and checkpoints stay in files. The examples for cloud services were not run against them.
  - Docs: [Signers](docs/signers/README.md)
- **`scitt-client`, `scitt-server`, `scitt-conformance`: demand a post-quantum certificate.**
  - Effect: With `--require-post-quantum-certificate`, for the server's own connections `-of-log`, `-of-logs` or `-of-witnesses`, nothing is sent to a server without ML-DSA.
  - Limit: Off by default. Without it, trusting a classical authority too leaves room for whoever can break its signatures.
  - Docs: [Certificates](crates/scitt-server/README.md#certificates)
- **`scitt-client attach`: a statement and its receipts in one file.**
  - Effect: `verify` reads the receipts in it, also of several services and of scitt-ccf-ledger, and says of each whose it is and what it proves.
  - Limit: 64 receipts at most, and none with the tree MMR. Whether two services belong to one operator, no program can tell.
  - Docs: [Statements with receipts](crates/scitt-client/README.md#statements-with-receipts)
- **`scitt-client verify --require-receipts`: ask for the receipts of several services.**
  - Effect: `--service-key` can be there once for each service, and two receipts of one service count once.
  - Docs: [Statements with receipts](crates/scitt-client/README.md#statements-with-receipts)
- **`scitt-client`: `sign` and `verify` take a digest in place of the file.**
  - Effect: `--digest sha256:...` is enough for a container image. The output says that no file was read.
  - Docs: [Recipes](crates/scitt-client/RECIPES.md)
- **`scitt-client verify --allow-nonconforming`: check statements that break a rule of RFC 9943.**
  - Effect: The signature of the working group's example can be checked. The output names the rule, here a time in a CBOR tag.
  - Docs: [Statements of others](crates/scitt-client/README.md#statements-of-others)
- **`scitt-client`: sign with a certificate, and verify with a root.**
  - Effect: `sign --certificates` puts them into the statement. `verify --issuer-root` checks them at the time of registration that the receipt shows.
  - Limit: Without a receipt the time is now. Whether a certificate was revoked is not checked.
  - Docs: [Certificates](crates/scitt-client/README.md#certificates)

## [scitt 0.2.0] - 2026-12-24

### Changed

- **`scitt`: a time in a CBOR tag is another error now.**
  - Was: `Statement::read` gave `Category::Encoding`.
  - Effect: It gives `Category::Claims`, and `CoseStatement::read` takes such a statement.
- **`scitt`: a statement or a receipt is signed only with the key that it names.**
  - Was: `sign` took any key of the same type. Nobody could verify the result.
  - Effect: Another key is an error of the category `key`.
  - Limit: A `kid` that the caller chose with `key_id`, and certificates, are not compared.
- **`scitt`: a policy with a name in two groups is refused.**
  - Effect: `Policy::read` gives `Category::Note` for a name that is a member of a group more than once.
  - Do: Give each witness and each group one place.
- **`scitt`: a policy with two keys of one name and one key id is refused.**
  - Effect: A signature line could not say which of the two made it.

### Added

- **`scitt`: the module `certificate` checks the certificates of an issuer.**
  - Effect: `Statement::verify_with_certificates` needs trusted certificates, rules and a time. `Category` has three more variants, and `Part` has `Certificates`.
  - Limit: Paths need ML-DSA (FIPS 204) unless `PathRules::allow_classical` is set.
  - Docs: [Library](crates/scitt/README.md)
- **`scitt`: `certificate::is_valid_at` says whether a certificate is valid at a time.**
  - Effect: A program can refuse one that has ended, before it signs with it.
  - Limit: It looks at the dates of that one certificate, and at nothing else.
- **`scitt`: a policy says how many dishonest witnesses a second log needs.**
  - Effect: `Policy::witnesses_for_a_second_log` gives the number, also for groups of groups.
- **`scitt`: `Policy::is_enough` says whether some of the witnesses satisfy the quorum.**
  - Effect: It needs no signatures, so a caller can ask before there are any.
- **`scitt`: `certificate::ml_dsa` gives rustls the ML-DSA of FIPS 204.**
  - Effect: ML-DSA-44, ML-DSA-65 and ML-DSA-87, checked by the library that the build has.
- **`scitt`: the trait `signer::Signer` is for a key that is somewhere else.**
  - Effect: `sign_with` of a statement or a receipt takes one, and checks the signature first. `ecdsa_from_der` converts what most devices give.
- **`scitt`: signatures with PS384 and PS512 can be checked.**
  - Effect: `Algorithm` has both, for statements. A policy of `scitt-server` can name them for an issuer.
  - Limit: The library does not sign with them, and refuses them in receipts.
- **`scitt`: `CoseStatement` gives the claims and the digest of a statement.**
  - Effect: `claims`, `hash_envelope` and `has_tagged_time` are new, and `VerifiedCose` has `hash_envelope`. Both kinds of receipt have `stated_key_id` and `stated_log_name`.

## [scitt-server 0.1.0] - 2026-12-23

### Changed

- **`scitt-server`: a log made with 0.1.0 opens in every later 0.x version.**
  - Effect: Or that version has a command that converts it. The library and the command line follow Cargo's rules for 0.x.
  - Limit: No independent audit has been made.
  - Docs: [Versions](crates/scitt-server/README.md#versions)
- **`scitt-server`: a log made with 0.1.0-alpha.3 opens as it is.**
  - Effect: Once its keys or its policy were changed, 0.1.0-alpha.3 refuses it.
  - Limit: It is refused if somebody wrote a text that is no date into `runs_until` of its policy.
  - Docs: [Versions](crates/scitt-server/README.md#versions)
- **`scitt-server`: `runs_until` in a policy has to be a date.**
  - Was: Any text was taken.
  - Do: Write a day such as `2030-12-31`, or `null`.
- **`scitt-server`: in the library, `apply` is a function of its own.**
  - Was: `Service::apply` changed a service that was open.
  - Effect: `apply` takes the directory of the log. `receipt_keys` of `Service` replaces `algorithm`.
  - Do: Close the `Service` before, and open it again after.
- **`scitt-server`: no line about an early version at each start.**
  - Effect: `--help` and the start page have none either. Warnings about weaker options stay.

### Added

- **`scitt-server keys`: a receipt key can be replaced, or withdrawn if it was stolen.**
  - Effect: `make`, `next`, `sign` and `apply` log keys that the operator signed. The next start signs with them, also for older entries.
  - Do: Stop the service for `apply`. Delete the old private key afterwards.
  - Limit: The ML-DSA-44 key for checkpoints never changes. The key set does not say that a key is withdrawn, only `/keys` does.
  - Docs: [Keys](crates/scitt-server/README.md#keys)
- **`scitt-server`: a second receipt for clients that do not know ML-DSA (FIPS 204).**
  - Effect: With `init --classical-receipt-key`, or a key added later, `GET /entries/{id}?alg=-7` answers with an ES256 receipt.
  - Limit: An answer without `alg` stays a receipt with ML-DSA.
  - Docs: [Keys](crates/scitt-server/README.md#keys)
- **`scitt-server init --operator-key`: a log can have several operators.**
  - Effect: Each can sign the next policy and the next keys. With one key only, `init` warns.
- **`scitt-server init --allow-removal`: keeps the way open to remove statements one day.**
  - Effect: The first policy announces it. A later one can turn it off, and never on.
  - Do: Decide before `init`. A log made without it can never remove a statement.
  - Limit: The command that removes a statement does not exist yet.
  - Docs: [Removal](crates/scitt-server/README.md#removal)
- **`scitt-server`: the signed policy says how to check a receipt of the log.**
  - Effect: `entry_rule` names how an entry is made from a statement, and `receipt_profile` the tree. In an older log, the next policy has them.
  - Docs: [Versions](crates/scitt-server/README.md#versions)
- **`scitt-server`: the signed policy and keys in force can be fetched.**
  - Effect: `/policy` and `/keys` answer with them as COSE, and so do `/tlog/1/policy` and `/tlog/1/keys`.
- **`scitt-server witness`: be a witness for the logs of other operators.**
  - Effect: It signs a checkpoint with ML-DSA-44 (FIPS 204) only if that extends the last one. `init` makes it, `serve` runs it, `evidence` prints forks.
  - Do: Never start it from a backup of its directory. Make a new witness instead.
  - Limit: `scitt-server` does not send the checkpoints of its own log to witnesses yet.
  - Docs: [Witness](crates/scitt-server/README.md#witness)

## [scitt-client 0.1.0] - 2026-12-23

### Changed

- **`scitt-client`: options, exit statuses and output follow Cargo's rules for 0.x.**
  - Effect: A change that breaks a caller needs 0.2.0. New members of the output can come before that. The library follows them too.
  - Limit: No independent audit has been made.

### Added

- **`scitt-client`: a receipt under a withdrawn key no longer proves a registration.**
  - Effect: With `--keys-statement`, `verify` ends with status 13, and so does `register` if no better receipt comes. Nothing is sent if every usable key is withdrawn.
  - Limit: A checkpoint with cosignatures from before the withdrawal is not read yet. A fresh receipt settles it.
  - Docs: [Withdrawn keys](crates/scitt-client/README.md#withdrawn-keys)
- **`scitt-client fetch-keys`: the signed statement about the keys is saved, too.**
  - Effect: `service.pem.keys-statement` has it byte for byte. Withdrawn keys are left out of `service.pem`, with a warning.
  - Do: Give it to `verify` and `register` as `--keys-statement`, with the operator's key as `--operator-key`.
  - Limit: Without the operator's key, "active" is only the word of the service. A service without such a statement gets a warning.
  - Docs: [Withdrawn keys](crates/scitt-client/README.md#withdrawn-keys)
- **`scitt-client`: an old or contradicting statement about the keys is refused.**
  - Effect: `--known-statement` compares it with one that you have. An old one would hide a withdrawal. The same one again gives a warning.
  - Docs: [Withdrawn keys](crates/scitt-client/README.md#withdrawn-keys)
- **`scitt-client`: the library fetches the keys statement and knows withdrawn keys.**
  - Effect: `Client::fetch_keys_statement` gives the bytes. `Settings::withdrawn_keys` takes the withdrawn keys, and `Error` has four more variants.

## [scitt 0.1.0] - 2026-12-23

### Changed

- **`scitt`: the feature `experimental-ccf` is now `ccf`.**
  - Effect: A build that names the old feature fails.
  - Do: Change the name in `Cargo.toml`.
  - Limit: The format is a draft without an assigned number, so a later version can read other receipts with it.
- **`scitt`: a key set can have 2,048 keys and 4,194,304 bytes.**
  - Was: 256 keys and 65,536 bytes, which is 32 keys for ML-DSA-65 (FIPS 204).
  - Effect: The keys of a log that has changed them often can still be fetched. `scitt-client` reads files of keys up to 8 MiB.
- **`scitt`: the interface follows Cargo's rules for 0.x.**
  - Effect: A change that breaks a caller needs 0.2.0. The feature `ccf` is the exception.
  - Limit: No independent audit has been made.

### Added

- **`scitt`: the module `witness` decides whether a witness signs a checkpoint.**
  - Effect: It answers an `add-checkpoint` request of C2SP tlog-witness, and hands over two checkpoints of one size with different roots.
  - Limit: The library stores and sends nothing.
  - Docs: [Library](crates/scitt/README.md)

## [scitt-server 0.1.0-alpha.3] - 2026-12-23

### Changed

- **`scitt-server`: TLS needs a post-quantum key exchange.**
  - Effect: TLS 1.3 with ML-KEM (FIPS 203) only. A client without it is refused,
    and standard error says why.
  - Do: update such clients, or start with `--allow-classical-tls`. Each start
    and the metrics then show it.
  - Limit: behind a proxy, the proxy has to require it. The certificate stays
    classical.
- **`scitt-server`: the service signs with ML-DSA (FIPS 204).**
  - Was: ES256 receipts were the default.
  - Effect: receipts and operator statements have ML-DSA-65, or ML-DSA-87 with
    `init --algorithm`. Checkpoints have ML-DSA-44.
  - Limit: many verifiers do not know ML-DSA yet. For checkpoints, `init
    --classical-checkpoint-key` adds Ed25519.
- **`scitt-server`: issuers need a key for ML-DSA.**
  - Do: name an issuer that has none with `--classical-issuer`, in `init` and in
    `policy next`.
  - Effect: the signed policy and each start name classical issuers. The metrics
    count classical entries, and `verify` names the issuers that have some.
- **`scitt-server`: the log has a new format.**
  - Effect: a log made by 0.1.0-alpha.2 is refused.
  - Do: make a new log.
- **`scitt-server`: the library has new functions for the setup and the policy.**
  - Effect: `Setup::new` takes only the address, and `next_policy` takes
    `PolicyChanges`.

### Fixed

- **`scitt-server`: the time of an entry never goes back.**
  - Effect: with a clock that is behind, new entries get the time of the newest
    one. The start and the metrics say so.
- **`scitt-server`: a reader that stops early no longer ends a command.**
  - Was: `scitt-server verify | head -n 1` could end with status 101.
- **`scitt-server`: a policy can be longer than 65,536 bytes.**
  - Was: about 20 issuers with ML-DSA keys were the most.

## [scitt-client 0.1.0-alpha.3] - 2026-12-23

### Added

- **`scitt-client verify`: each signature is named, and whether it is post-quantum.**
  - Effect: `signatures` in the output lists statement and receipt; `--require-post-quantum` ends with status 11 if one is not ML-DSA (FIPS 204).
  - Docs: [Post-quantum](crates/scitt-client/README.md#post-quantum)
- **`scitt-client keygen`: `--algorithm ml-dsa-87` makes a key of that kind.**
  - Effect: Statements can be signed with ML-DSA-87 (FIPS 204).
- **`scitt-client`: `signs_post_quantum_receipts` says whether a key can sign a post-quantum receipt.**
  - Effect: In the library it is true for ML-DSA-65 and ML-DSA-87 (FIPS 204), and not for ML-DSA-44, which signs checkpoints only.

### Changed

- **`scitt-client`: a service without post-quantum TLS is refused.**
  - Was: The key exchange with ML-KEM (FIPS 203) was tried first, and a classical one was taken.
  - Effect: Over `https` nothing is sent without TLS 1.3 and ML-KEM, with `--resume` and `fetch-keys` too. The status is 7, with `--resume` 8.
  - Do: For an older service add `--allow-classical-tls` to the call.
  - Limit: `http`, which is for an address of this machine only, has no TLS and gives no warning.
  - Docs: [Post-quantum](crates/scitt-client/README.md#post-quantum)
- **`scitt-client register`: the receipt has to be a post-quantum one.**
  - Effect: Without the service's ML-DSA key (FIPS 204) nothing is sent. A classical receipt that comes alone and verifies is saved, with status 12.
  - Do: Give the service's ML-DSA-65 or ML-DSA-87 key, or add `--allow-classical-receipt`.
  - Limit: Many services have no ML-DSA key yet, and `scitt-server` gives no second receipt yet.
  - Docs: [Post-quantum](crates/scitt-client/README.md#post-quantum)
- **`scitt-client keygen`: the default is ML-DSA-65.**
  - Was: `--algorithm` had to be given.
  - Do: Name `--algorithm es256` for a service that knows no ML-DSA. A warning says that the key is classical.
- **`scitt-client`: the output has another form in two places.**
  - Effect: `algorithm` is a name, with `algorithm_number` beside it, and `post_quantum` in `sign` and `inspect`. `warnings` is a list and replaces `warning`.
  - Do: Adapt programs that read it.
- **`scitt-client`: the library takes `Settings`.**
  - Effect: `Client::new` takes `&Settings` in place of `&Roots`, and `register` and `resume` take `&Options`.
  - Do: Put `Roots` into `Settings::roots`.

### Fixed

- **`scitt-client register --resume`: without an answer nothing is said to be accepted.**
  - Was: The status was 6, as if the service had accepted the statement.
  - Effect: The status is 8 and `error` is `no-answer`. `location` is for the next try.
- **`scitt-client register`: a receipt that cannot be saved leaves its location.**
  - Effect: The output has `location`, `entry` and the warnings, so that `--resume` can fetch the receipt again.

## [scitt 0.1.0-alpha.4] - 2026-12-23

### Added

- **`scitt`: `is_post_quantum` says whether a signature is ML-DSA (FIPS 204).**
  - Effect: key types, algorithms and the signature types of checkpoints have
    it, so a program needs no list of its own.
  - Do: Nothing.
  - Limit: The library still reads and checks classical signatures.
  - Docs: [Library](crates/scitt/README.md)
- **`scitt`: `SignatureCheck` says whether every signature of an entry is post-quantum.**
  - Effect: it takes a checked statement, its receipt, a checkpoint and the
    witnesses, and names the parts that have no ML-DSA signature (FIPS 204).
  - Do: Nothing.
  - Limit: The answer is about signatures, not about whether the checkpoint
    covers the entry.
  - Docs: [Library](crates/scitt/README.md)
- **`scitt`: checked statements and receipts say which algorithm signed them.**
  - Effect: both have `algorithm()`, `Receipt` has `algorithm_number()`, and a
    trusted log shows its keys.
  - Do: Nothing.
  - Docs: [Library](crates/scitt/README.md)

## [scitt-server 0.1.0-alpha.2] - 2026-12-23

Experimental: for trying out. The format of the log will change, without a way
to convert it.

### Added

- `scitt-server`: a signed checkpoint for each commit, with Ed25519 and,
  in a log with ML-DSA receipts, with ML-DSA-44 too. The tree is served as
  tiles in the format of C2SP, and the statements for everybody.
- `scitt-server`: statements that come at the same time share one commit and one
  sync of the disk.
- `scitt-server serve --tls-cert --tls-key`: TLS 1.3 and 1.2, with the key
  exchange X25519MLKEM768 first. The files are read again at a SIGHUP.
- `scitt-server serve --metrics`: numbers about the service for Prometheus.
- `scitt-server serve --min-free-disk`: with less free space nothing is
  registered, and receipts are still given.
- `scitt-server backup` copies the log while the service runs.
- `scitt-server`: an anchor file outside the log, with a line for each
  checkpoint. A service that was started from an older copy finds it there and
  registers nothing. `scitt-server override` lets the operator go on when the
  anchor file is lost.
- `scitt-server policy`: `next`, `sign` and `apply` change who may register. The
  change is an entry of the log, signed by the operator.
- `scitt-server verify --checkpoint` checks that the log continues a checkpoint
  that somebody kept.
- The feature `openssl` takes the signatures and TLS from the OpenSSL of the
  system, 3.5 or later, instead of AWS-LC. It needs the default features off.

### Changed

- `scitt-server`: in the library, `serve` takes `Options`, and `verify` takes the
  checkpoints that the log must continue.
- `scitt-server`: the log has a new format, and one of 0.1.0-alpha.1 is
  refused. Make a new log.

## [scitt-client 0.1.0-alpha.2] - 2026-12-22

Experimental: for trying out. Options, output and files will change.

### Added

- `register --resume --algorithm` fetches a receipt under one algorithm from a
  service that has several keys, and `Client::resume_with_algorithm` does it in
  the library. A service without one ends it with the new exit status 10.
- The feature `openssl` takes the cryptography, that of TLS too, from the
  OpenSSL of the system, 3.5 or later, instead of AWS-LC. It needs the default
  features off.

### Changed

- A program that uses the library with the default features off now has to name
  `aws-lc` or `openssl`.

## [scitt 0.1.0-alpha.3] - 2026-12-22

Experimental: for trying out. The interface will change.

### Added

- The feature `openssl` takes the cryptography from the OpenSSL of the system,
  3.5 or later, instead of AWS-LC. It needs the default features off.
- `Registration::resume_with_algorithm` asks a service for a receipt under one
  algorithm, for example ML-DSA-65. If the service has none, the run ends with
  the new `Outcome::NotAvailable`.
- The feature `experimental-ccf` checks the receipts of Microsoft's
  scitt-ccf-ledger.

### Changed

- An RSA key with an exponent of 2^33 or more is refused by a rule of the
  library, whatever cryptographic library it is built on. AWS-LC refused such
  keys before.

## [scitt-client 0.1.0-alpha.1] - 2026-12-22

Experimental: for trying out. Options, output and files will change.

### Added

- The command `scitt-client`: it makes keys, signs statements about files,
  registers them over HTTPS, checks the receipts, and shows what is in them.
- The library under it, which adds HTTP to the client of `scitt`.

## [scitt 0.1.0-alpha.2] - 2026-12-22

Experimental: for trying out. The interface will change.

### Added

- The feature `signer`, off by default, with private keys that are
  made, read and written as PKCS #8, and used.

## [scitt-server 0.1.0-alpha.1] - 2026-12-22

Experimental: for trying out. The format of the log will change, without a way
to convert it.

### Added

- The program `scitt-server` and the library under it. `init` makes a log with
  its keys and a policy that names the issuers. `serve` registers statements
  over HTTP and answers with receipts signed with ES256 or ML-DSA-65. `verify`
  checks a whole log offline. What is missing so far is in the README of the
  crate.

## [scitt 0.1.0-alpha.1] - 2026-12-22

Experimental: for trying out. The interface will change.

### Added

- The library crate `scitt`: the Merkle tree of RFC 9162 with inclusion and
  consistency proofs; signed statements and hash envelopes, written, read and
  checked; receipts (RFC 9942), written, and checked offline; checkpoints and
  their cosignatures, trust policies, proof files and tiles in the formats of
  C2SP; a client of the SCITT Reference APIs that leaves HTTP to its caller;
  signatures with ECDSA (P-256, P-384), Ed25519 and ML-DSA, and with RSA for
  statements.
- Test vectors in `docs/vectors`, and fuzz targets that start from them.

[Unreleased]: https://github.com/NormB/scitt-server/commits/main
