+++
title = "A tamper-evident log for signed statements"
template = "index.html"

[extra]
eyebrow = "Open source · Written in Rust · Post-quantum by default"
lead = "scitt-server answers each statement with a receipt that anyone can check offline. A change or a removal in the log shows to whoever kept a receipt or a checkpoint. It follows SCITT, the IETF architecture for the transparency of supply chains."
pq_line = "**Post-quantum by default:** key exchange with ML-KEM and signatures with ML-DSA (FIPS 203 and 204) are required. Whatever is weaker is an option that says so. See [post-quantum](@/docs/post-quantum.md)."

# The notice above the headline.
public_title = "What you register is public and stays"
public_notice = "Issuer, subject and digest of a statement cannot be taken back. Never put personal data in them. If you run a log or register in one, you are responsible for what it holds being lawful where you are. [Personal data and the law](@/docs/personal-data.md) says what that means, with the sources. It is not legal advice."

# The section on post-quantum.
pq_title = "Post-quantum by default"
pq_intro = "A log is meant to be checked for years, and its traffic can be recorded today. So both programs require post-quantum algorithms. Each weaker choice is an option with a name, and it can be seen."
pq_protects = [
  "**ML-KEM** (FIPS 203) protects traffic that somebody records today and could read later with a quantum computer.",
  "**ML-DSA** (FIPS 204) protects signatures for the years that a log lives, against somebody who can forge a classical one by then and make a receipt with a date of today.",
  "The **SHA-256** of the tree is not weakened by known quantum attacks in a way that matters here.",
]
pq_costs = [
  "A statement signed with ML-DSA-65 has about 3.5 KB, not 0.25 KB, and its receipt about 4 KB.",
  "Many SCITT services and clients do not know ML-DSA yet and cannot check such a receipt.",
  "A certificate for TLS can have ML-DSA too. As far as we know no public authority issues one, so a public service still shows who it is with a classical one.",
  "Older TLS clients, such as those on OpenSSL before 3.5, connect only if the operator allows them.",
]

[[extra.pq]]
where = "Connections"
default = "TLS 1.3 with ML-KEM only"
weaker = "`--allow-classical-tls`, for the service and for the client"

[[extra.pq]]
where = "Receipts"
default = "ML-DSA-65, or ML-DSA-87"
weaker = "A second key for ES256, with `init --classical-receipt-key`. It signs only for a client that asks for it"

[[extra.pq]]
where = "Checkpoints"
default = "ML-DSA-44"
weaker = "A signature with Ed25519 beside it, with `--classical-checkpoint-key`"

[[extra.pq]]
where = "Issuers"
default = "ML-DSA-65 or ML-DSA-87"
weaker = "One issuer at a time, with `--classical-issuer`. The signed policy in the log names it"

[[extra.start]]
title = "Install"
body = "Programs for Linux, cargo or a container image, and how to check where they came from."
link = "@/docs/install.md"
link_text = "Install"

[[extra.start]]
title = "Start a service"
body = "A key for an issuer, a log with a policy that admits it, and the service on your machine."
link = "@/docs/getting-started.md"
link_text = "Getting started"

[[extra.start]]
title = "Register a statement"
body = "Sign a statement about a file, register it, check its receipt offline, and see a changed file refused."
link = "@/docs/first-statement.md"
link_text = "Register your first statement"

[[extra.features]]
title = "Receipts to check offline"
icon = "receipt"
body = "A COSE receipt (RFC 9942) proves that the log recorded this very statement. Checking it needs the public key of the service and no network."
link = "@/docs/first-statement.md"
link_text = "Your first statement"

[[extra.features]]
title = "A log that everybody can read"
icon = "log"
body = "The tree is served as tiles in the format of C2SP, with a signed checkpoint for each commit, and so are the statements and their times."
link = "@/docs/checkpoints.md"
link_text = "Checkpoints and tiles"

[[extra.features]]
title = "Hashes only"
icon = "hash"
body = "A statement holds a digest, an issuer and a subject. One with content, or with a header that could hold some, is refused."
link = "@/docs/policy.md"
link_text = "Policy and issuers"

[[extra.features]]
title = "The policy is in the log"
icon = "policy"
body = "Who may register, and which keys sign, are entries of the log, signed with a key that is not on the server. Each change is one too, so everybody can see it."
link = "@/docs/policy.md"
link_text = "Policy and issuers"

[[extra.features]]
title = "It notices an old copy"
icon = "anchor"
body = "An anchor file outside the log knows the newest state. Started from an older backup, the service registers nothing and says why."
link = "@/docs/backup.md"
link_text = "Backup and the anchor file"

[[extra.features]]
title = "Witnesses"
icon = "log"
body = "Others sign the checkpoints of the log, and never two versions of it. The same program can be such a witness, so operators can watch over each other."
link = "@/docs/witnesses.md"
link_text = "Ask witnesses"

[[extra.features]]
title = "Copies that check"
icon = "log"
body = "Anybody can keep a copy that repeats each decision of the operator, search it, and give the log lost entries back."
link = "@/docs/copies.md"
link_text = "Copy, search and restore"

[[extra.features]]
title = "Made for many clients"
icon = "program"
body = "Limits for each address and each issuer, which the operator chooses, so that one client cannot use up what is there for all."
link = "@/docs/limits.md"
link_text = "Limits and proxies"

[[extra.features]]
title = "Nothing else to run"
icon = "program"
body = "No database server and no queue. TLS, backup, a check of the whole log and numbers for Prometheus are built in."
link = "@/docs/systemd.md"
link_text = "Run it under systemd"
+++

## Known limitations

[Status](@/docs/status.md) has the whole list. No independent audit has been made.

- **A log needs witnesses to be believed.** Without them, which its policy has to name, an
  operator can show different logs to different people. Whoever checks has to
  [choose the witnesses](@/docs/proofs.md).
- **The time of an entry is the word of the operator.**
- **A statement cannot be removed.**
- **Revoked certificates** of issuers are not noticed.

## What it will not do

- **Store your content.** The log is permanent, so it takes digests only.
- **Tell you that a statement is true.** A receipt shows that the statement was
  recorded, and that it has not changed since. The time is the operator's word.
- **Prove on its own that everyone sees the same log.** That takes independent
  [witnesses](@/docs/witnesses.md).

## Who it is for

- **Operators** who run a service for others: [systemd](@/docs/systemd.md) or a
  [container](@/docs/container.md), [TLS](@/docs/tls.md), [limits](@/docs/limits.md),
  [sizing](@/docs/sizing.md), [backup](@/docs/backup.md) and
  [monitoring](@/docs/monitoring.md).
- **Issuers** who sign statements about releases, records or logs: the
  [client](@/docs/client.md) and its exit codes.
- **Those who check**: a receipt with `scitt-client verify`, or a [proof](@/docs/proofs.md)
  with the signatures of witnesses, both without a network. Or a whole log, with a
  [copy](@/docs/copies.md) of it.
- **Developers** of programs that sign or check: the [library](@/docs/library.md)
  and the [HTTP interface](@/docs/http-api.md).
