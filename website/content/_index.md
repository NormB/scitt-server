+++
title = "Show that a file is still the one you signed"
template = "index.html"

[extra]
eyebrow = "Open source · Runs on Linux · Signatures meant to resist quantum computers"
lead = "You sign a short message about a file: a statement. scitt-server writes it into a log that can only grow, and gives you a receipt. With the receipt, anyone can check that this exact file was recorded, without asking you or the server."
standard_line = "The standards call this a *transparency service*. Their name is SCITT: Supply Chain Integrity, Transparency and Trust. The [glossary](@/docs/glossary.md) explains each word."

# The notice above the headline.
public_title = "What you register is public and stays"
public_notice = "Whoever can reach the service can read each entry of its log: who signed, the name of the thing, and the fingerprint (SHA-256 hash) of the file. Nobody can delete an entry, so never put personal data in one. You are responsible that what you register or keep is lawful where you are. See [personal data and the law](@/docs/personal-data.md), which is not legal advice."

# The three cards of the documentation's first page.
[[extra.start]]
title = "Get started"
body = "Install two programs, register a file, check it, and see a changed file refused. All on your machine."
link = "@/docs/getting-started.md"
link_text = "Get started"

[[extra.start]]
title = "Look inside"
body = "What a statement and a receipt say, and what they prove and what not."
link = "@/docs/first-statement.md"
link_text = "Your first statement"

[[extra.start]]
title = "Run a service"
body = "A service that others can use, with its own user, TLS on port 443 and a start at boot."
link = "@/docs/systemd.md"
link_text = "Run it under systemd"

# When somebody needs this.
[[extra.uses]]
title = "You publish software"
body = "Users check that their download is what you released. A secret second build has no entry, or one that everybody can see."

[[extra.uses]]
title = "You keep records"
body = "Years later you show that a report is still the registered one. If somebody else runs the service, that also convinces those who do not trust you."

[[extra.uses]]
title = "Programs work for you"
body = "A build system or an AI agent registers what it made. Later you see that nobody changed it."
+++

## What it does not do

- **It does not say that a statement is true**, only that somebody signed it and that it was recorded.
- **It does not store your files**, and it cannot delete an entry.
- **It does not prove alone that everybody sees the same log.** For that, independent servers, called
  [witnesses](@/docs/glossary.md#witness), sign what they saw of it.

No independent audit has been made. [What it does, and what not](@/docs/about.md) says more, also about
logs for internal records only.

## Why not `SHA256SUMS` with a GPG signature? {#signed-checksums}

That is enough to show that a file is yours. A log also shows what else you signed.
[Compare the two](@/docs/comparison.md#signed-checksums).
