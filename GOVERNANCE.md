# Governance

## Who does what

| Role | Who | What they do |
|---|---|---|
| Maintainer | The accounts in [MAINTAINERS.md](MAINTAINERS.md): today one | Decides what is built and by which rules changes are merged, handles security reports, enforces the [Code of Conduct](CODE_OF_CONDUCT.md) |
| Committer | Nobody besides the maintainer today | Merges reviewed pull requests |
| Contributor | Anyone whose pull request is merged | Follows [CONTRIBUTING.md](CONTRIBUTING.md): the test first, the hooks turned on, each commit signed and signed off |

Anyone may open an issue or a pull request.

## Becoming a committer

A contributor with several merged pull requests may ask for it in an issue. The
maintainer decides. [Getting commit access](MAINTAINERS.md#getting-commit-access)
has the conditions.

## How decisions are made

- A change is a pull request against `main`.
- A change to the design, a new crate or a change to what goes into a log
  starts as an issue.
- While there is one maintainer, the maintainer decides, in the open, on the
  issue or the pull request.

## Relation to the IETF

SCITT is the name of a working group of the IETF. This project implements what
that group publishes. It is independent: not a product, a reference
implementation or a statement of the IETF.

## If the maintainer is not available

These are facts about the project as it is, not plans:

- There is one maintainer and no named successor.
- The code is under the [MIT](LICENSE-MIT) and [Apache 2.0](LICENSE-APACHE)
  licenses, so anyone may fork it and continue without asking.
- Each release can be checked against the commit it was made from, as
  [Checking a release](RELEASING.md#checking-a-release) describes.
- A log needs nothing from this project to go on running, and receipts can be
  checked without the service that gave them.
- What is published is in three places, all under the maintainer's accounts:

  | Place | What is there |
  |---|---|
  | [crates.io](https://crates.io/crates/scitt-server) | The crates `scitt`, `scitt-server` and `scitt-client` |
  | [GitHub releases](https://github.com/NormB/scitt-server/releases) | The crate files, their checksums and the attestations |
  | [scitt-server.com](https://scitt-server.com/) | The site, from GitHub Pages |

## Changing this document

By pull request, like any other file.
