# Security policy

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Report it privately through
[GitHub's security advisories](https://github.com/NormB/scitt-server/security/advisories/new):
on this repository, open the Security tab and choose "Report a vulnerability".
Include:

- what the problem is, and in which file or section
- how to reproduce it, or how an attack would go
- what an attacker could do with it
- a name or handle for the credit, if you want one

## Response

These are targets, not guarantees: the project has one maintainer.

| Stage | Target |
|---|---|
| Acknowledgment | 48 hours |
| Initial assessment | 7 days |
| Fix for a critical problem | 30 days |
| Public disclosure | After the fix is released |

## Supported versions

The newest 0.x version of `scitt`, `scitt-server` and `scitt-client` is supported. A fix
is made on `main` and ships in the next version of the crate; no older version gets one.
Reports about the design and about the code on `main` are welcome too.

No independent audit of the project has been made.

## Scope

[Threat model and limits](https://scitt-server.com/docs/threat-model/) says what a service protects against
and what it does not.

A report that somebody can do one of these is in scope:

- **Receipts**: get a receipt accepted for a statement that was not recorded.
- **The log**: change, remove or reorder what is in a log without `verify`, the
  start of the service or a kept checkpoint showing it, apart from the known
  limits below.
- **The policy**: have a statement recorded that the policy of the log refuses,
  or change the policy without the operator key.
- **Keys**: learn a private key, or make a program use a key that others can
  read.
- **Content**: get content past the rule that only digests are logged.
- **Parsing**: crash a program, or make it use memory or time without limit, with
  input that it reads.
- **TLS and HTTP**: get around TLS, or smuggle a request between two others.

Out of scope, because they are known and documented:

- A dishonest operator who shows different logs to different people, if
  the policy of the log names no witnesses, or if too many of them are dishonest.
- A changed time of registration in the database. The time is not in the tree.
- A copy of the log that runs elsewhere with a copy of its anchor file.
- A flood of requests or connections from many addresses. The limits are for each
  address and each issuer.
- Whatever needs the private keys, or root on the host.
- Reports of scanners without a demonstrated effect.

## Post-quantum key exchange

[Post-quantum](https://scitt-server.com/docs/post-quantum/) covers signatures too. `scitt-server` and
`scitt-client` connect only with TLS 1.3 and one of these groups, in their order:

| Built on | Groups |
|---|---|
| AWS-LC (default) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 |
| OpenSSL 3.5 or later | X25519MLKEM768 |

`--allow-classical-tls` adds secp256r1, secp384r1 and TLS 1.2, which has no
post-quantum group. A service can have a certificate with ML-DSA (FIPS 204) beside a
classical one, and clients can demand it; the
[server's README](crates/scitt-server/README.md#certificates) says how. Using these libraries
does not make a program validated: nothing here is, under FIPS 140-3 or anything
else.

## Verifying a release

Each [release on GitHub](https://github.com/NormB/scitt-server/releases) has the
crate file, from 0.2.0 on the programs, `SHA256SUMS` and a signed statement of the
commit and the workflow that made them. The container image has such a statement too. [Checking a release](RELEASING.md#checking-a-release) has the
commands.

## Disclosure

A fix is released first. The advisory is then published on GitHub, with credit to
the reporter unless they ask not to be named. It names the affected and the fixed
versions and the severity, and no details.

**Install the [latest release](https://github.com/NormB/scitt-server/releases/latest). It
contains the current security fixes.**
