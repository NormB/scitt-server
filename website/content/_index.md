+++
title = "A small transparency service that anyone can host"
template = "index.html"

[extra]
eyebrow = "Open source · Written in Rust · One program, one SQLite file"
lead = "scitt-server records signed statements in a log that can only grow, and answers each with a receipt that anyone can check offline. It follows SCITT, the IETF architecture for the transparency of supply chains."
pq_line = "**Post-quantum:** key exchange with ML-KEM and signatures with ML-DSA (FIPS 203 and 204) are there today, and required by default from 0.1.0-alpha.3. See [post-quantum](@/docs/post-quantum.md)."

# The section on post-quantum. `pq_today` is the version of scitt-server and
# scitt-client that the middle column is about; scripts/website.py compares it
# with data/crates.toml.
pq_title = "Post-quantum first"
pq_intro = "A log is meant to be checked for years, and its traffic can be recorded today. So the project requires post-quantum algorithms by default from its next release on; in the current one they are there to choose."
pq_today = "0.1.0-alpha.2"
pq_from = "0.1.0-alpha.3"
pq_protects = [
  "**ML-KEM** (FIPS 203) protects traffic that somebody records today and could read later with a quantum computer.",
  "**ML-DSA** (FIPS 204) protects signatures for the years that a log lives, against somebody who can forge a classical one by then and make a receipt with a date of today.",
  "The **SHA-256** of the tree is not weakened by known quantum attacks in a way that matters here.",
]
pq_costs = [
  "A statement signed with ML-DSA-65 has about 3.5 KB, not 0.25 KB, and its receipt about 4 KB.",
  "Many SCITT services and clients do not know ML-DSA yet and cannot check such a receipt.",
  "From 0.1.0-alpha.3, older TLS clients connect only if the operator allows them with an option that says so.",
]

[[extra.pq]]
where = "Connections"
today = "X25519MLKEM768 comes first; a classical exchange with a peer that does not have it"
next = "TLS 1.3 with ML-KEM only"

[[extra.pq]]
where = "Receipts"
today = "ML-DSA-65 with --algorithm ml-dsa-65, else ES256"
next = "ML-DSA always; ES256 only as a second receipt"

[[extra.pq]]
where = "Checkpoints"
today = "ML-DSA-44 beside Ed25519, in a log with ML-DSA receipts"
next = "ML-DSA-44 always"

[[extra.pq]]
where = "Issuers"
today = "ML-DSA-65 and ML-DSA-87 are accepted, and classical algorithms too"
next = "ML-DSA only, unless the signed policy admits a classical algorithm for an issuer"

[[extra.start]]
title = "Install"
body = "Both programs with cargo, on Linux or another Unix, and how to check where they came from."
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
body = "Who may register is an entry of the log, signed with a key that is not on the server. Each change is one too, so everybody can see it."
link = "@/docs/policy.md"
link_text = "Policy and issuers"

[[extra.features]]
title = "It notices an old copy"
icon = "anchor"
body = "An anchor file outside the log knows the newest state. Started from an older backup, the service registers nothing and says why."
link = "@/docs/backup.md"
link_text = "Backup and the anchor file"

[[extra.features]]
title = "One program to run"
icon = "program"
body = "No database server and no queue. TLS, backup, a check of the whole log and numbers for Prometheus are built in."
link = "@/docs/systemd.md"
link_text = "Run it under systemd"
+++

## Known limitations

Of scitt-server 0.1.0-alpha.2; [status](@/docs/status.md) has the whole list.

- **No witnesses.** An operator can show different logs to different people, and
  nobody notices unless users compare checkpoints.
- **No certificates of issuers.** The policy lists each issuer with its keys.
- **No rate limits**, only limits on size, time, connections and waiting requests.
- **No way to change the keys of a log**, or to repair one that lost entries.

## What it will not do

- **Store your content.** The log is permanent, so it takes digests only.
- **Tell you that a statement is true.** A receipt shows that the statement was
  recorded, and that it has not changed since.
- **Prove on its own that everyone sees the same log.** That takes independent
  witnesses, which the [design](@/docs/design.md) includes.

## Who it is for

- **Operators** who run a service for others: [run it under systemd](@/docs/systemd.md),
  [TLS](@/docs/tls.md), [backup](@/docs/backup.md) and
  [monitoring](@/docs/monitoring.md).
- **Issuers** who sign statements about releases, records or logs: the
  [client](@/docs/client.md) and its exit codes.
- **Those who check**: a receipt with `scitt-client verify`, or a whole log with
  `scitt-server verify`. Neither needs a network.
- **Developers** of programs that sign or check: the [library](@/docs/library.md)
  and the [HTTP interface](@/docs/http-api.md).
