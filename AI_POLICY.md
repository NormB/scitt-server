# AI policy

This file states once, for the whole project, how AI coding agents take part
in scitt-server's development. scitt-server follows
[No AI Slop: A Manifesto](https://www.slopmanifesto.com/).

## AI agents in this project

- The maintainer sets the project's direction, its rules and its quality
  standards, and decides what is built.
- AI coding agents write code, tests and documentation, and review each
  other's work. A change is merged only when it has passed every gate below.
- The maintainer does not read every change before it reaches `main`.
- Commits, pull requests and files do not name the agent that wrote them. This
  file is the statement that agents take part in the work, for every change.

## Who is responsible

The maintainer listed in [MAINTAINERS.md](MAINTAINERS.md) takes full
responsibility for everything merged into `main`, whoever wrote it.

## The gates every change passes

The project's gates enforce its quality. Every change passes the same gates,
whoever wrote it:

- **A test with each change of behavior.** The test is written first and fails
  without the change ([Making a change](CONTRIBUTING.md#making-a-change)).
- **The commit hooks.** `.githooks/pre-commit` runs the fast checks: it refuses
  personal data, secrets and credit to an AI tool in what is staged, and runs the
  checks of `scripts/check-repo.sh`, and for a change to Rust code the format
  check and clippy with warnings denied. `.githooks/commit-msg` runs the same
  scan over the message and requires a
  [DCO sign-off](CONTRIBUTING.md#signing-off-commits).
- **The pre-push hook.** It refuses a commit without a good signature, and a
  commit message that the scan refuses.
- **The rules of `main`.** GitHub refuses a commit on `main` without a verified
  signature, keeps the history linear, takes changes only as pull requests, and
  requires the checks `repository`, `rust` and `openssl` to pass on a branch that
  is up to date. The last two are skipped for a change that cannot affect the
  Rust code.
- **CI.** Every pull request and every push to `main` runs
  `.github/workflows/ci.yml`: the scan of every tracked file, the links and the
  spelling, format, clippy, the tests on both cryptographic libraries, the oldest
  supported Rust and the check of the licenses. CodeQL reads the code, and every
  night the parsers are fuzzed.
