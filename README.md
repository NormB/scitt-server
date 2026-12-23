# scitt-server

A small transparency service that anyone can host, for
[SCITT](https://www.rfc-editor.org/rfc/rfc9943.html): Supply Chain Integrity,
Transparency and Trust.

> **Status: experimental.** Alphas are published of the library
> [`scitt`](https://crates.io/crates/scitt), the server
> [`scitt-server`](https://crates.io/crates/scitt-server) and the client
> [`scitt-client`](https://crates.io/crates/scitt-client). Do not use them for
> anything real: they will change, and nobody outside the project has reviewed
> them. The checkpoints of the server have no witnesses yet, so its operator has
> to be trusted. The [specification](docs/spec.md) says what the finished service
> will do.

[Try it](https://scitt-server.com/#try) runs a service and a client on one
machine.

## What it is for

Someone signs a statement: "this file is version 2", "this log ended here at
noon". A transparency service records the signed statement in a log that can
only grow, and gives back a receipt. Anyone can later check the receipt and
know that the statement was recorded and has not been changed, without
trusting the person who made it.

That works only if somebody independent runs the service. So the aim is a
service that is easy to run:

- one program, with no other server to install
- a log that shows if anything in it was changed or removed
- receipts that can be checked offline
- the interfaces of the SCITT standards, so that no one is tied to it

It is meant for any project that signs statements.
[sipnab](https://github.com/NormB/sipnab) and
[vcon-server](https://github.com/NormB/vcon-server) are the first two it is
designed with.

## What it is not

- **Not a place for content or personal data.** The log is permanent by
  design. Statements should carry fingerprints of data, never the data.
- **Not a proof that a statement is true.** A receipt proves who signed it,
  that it was recorded, and that it has not changed since.

## Documents

- [Design](docs/design.md): what is planned and why
- [Decisions](docs/decisions.md): options, choices, what a change would cost
- [Specification](docs/spec.md): the exact rules, with
  [test vectors](docs/vectors/README.md)

## Standards

| Document | What it covers | State |
|---|---|---|
| [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) | The SCITT architecture | Published |
| [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html) | COSE receipts | Published |
| [draft-ietf-scitt-scrapi](https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/) | The HTTP interface | Approved, waiting to be published as an RFC |

This is an independent open-source project. It is not a product or a reference
implementation of the IETF.

## Taking part

[CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change. A flaw in the
design is the most useful thing to report now: in an issue, or, if it is a
security problem, as [SECURITY.md](SECURITY.md) describes.
[GOVERNANCE.md](GOVERNANCE.md) says who decides.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
