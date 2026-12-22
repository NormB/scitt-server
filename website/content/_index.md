+++
title = "A small transparency service that anyone can host"
template = "index.html"
page_template = "page.html"
sort_by = "weight"

[extra]
status = "Nothing is released yet. There is no software to install."

# What exists today. Change a row when it stops being true.
[[extra.state]]
name = "Specification"
state = "Written"
kind = "done"
text = "The exact rules for the library and the server. They can still change."

[[extra.state]]
name = "Library"
state = "Being built"
kind = "now"
text = "`scitt`, in Rust: makes and checks statements, receipts and proofs."

[[extra.state]]
name = "Server"
state = "Not started"
kind = "later"
text = "Comes after the library, and uses it."

[[extra.others]]
name = "scitt-ccf-ledger"
url = "https://github.com/microsoft/scitt-ccf-ledger"
text = "Microsoft's service, for confidential-computing hardware."

[[extra.others]]
name = "capsule-anchor"
url = "https://github.com/action-state-group/capsule-anchor"
text = "A Python service with a public instance."

[[extra.others]]
name = "scittles"
url = "https://github.com/vcon-dev/scittles"
text = "Python and SQLite, from the vCon community."

[[extra.standards]]
name = "RFC 9943"
url = "https://www.rfc-editor.org/rfc/rfc9943.html"
text = "The SCITT architecture"

[[extra.standards]]
name = "RFC 9942"
url = "https://www.rfc-editor.org/rfc/rfc9942.html"
text = "COSE receipts"

[[extra.standards]]
name = "RFC 9995"
url = "https://www.rfc-editor.org/rfc/rfc9995.html"
text = "Statements over a hash"

[[extra.standards]]
name = "SCRAPI"
url = "https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/"
text = "The HTTP interface, approved and waiting to be published as an RFC"
+++
