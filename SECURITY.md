# Security policy

Only experimental alphas of `scitt`, `scitt-server` and `scitt-client` are
published. They are not for real use, and no version is supported: a fix goes
into the next alpha. Reports about the design and about the code on `main` are
welcome now, while changes are cheap.

## Reporting a problem

**Do not open a public issue for a security problem.** Report it privately
through
[GitHub's security advisories](https://github.com/NormB/scitt-server/security/advisories/new):
on this repository, the Security tab, then "Report a vulnerability". Say:

- what the problem is, and in which file or section
- how to reproduce it, or how an attack would go
- what an attacker could gain
- a name or handle for the credit, if you want one

The maintainer answers in the advisory. The project has one maintainer, so no
time for an answer is promised. A fix comes first; then the advisory is
published, with the credit you asked for.

## What counts

Anything that would let somebody:

- get a receipt accepted for a statement that was not recorded
- change, remove or reorder what is in a log without it being seen
- have a statement recorded that the log's policy refuses
- crash the software, or make it use memory or time without limit, with
  input it reads
- learn a private key, or get personal data into a log that is meant to
  refuse it
