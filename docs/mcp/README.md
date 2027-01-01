# Tools for an AI agent

`scitt-client mcp` gives an AI agent tools to check signed statements and, if you allow
it, to register its own. It is a server of the
[Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28) (MCP)
on standard input and output: the program with the agent starts it, and no port is
opened. The rules are in the [specification](../spec.md), section 20.4.

## What it is for

- **Check software or a model before use.** The agent has a file and a statement, and
  asks whether an issuer that you trust signed it, whether it is registered, and whether
  the file is the one that the statement is about.
- **Record what an agent did.** The agent writes a report into a file and registers its
  hash. Later anybody with the file can check that this report was there, and that it was
  not changed. The entry does not say that the report is true.

Several individual drafts at the IETF describe formats for records of AI agents. None is
a document of a working group, and this program follows none of them.

## Start it

```text
scitt-client mcp --dir /srv/agent/downloads \
  --trust-issuer https://you.example /srv/agent/keys/issuer.pub \
  --service-key /srv/agent/keys/service.pem \
  --url https://log.example
```

| Option | What it does |
|---|---|
| `--dir DIR` | The tools read files below this directory, and no others. Can be there several times |
| `--trust-issuer NAME PEM` | A signature of this issuer counts under these keys. Can be there several times |
| `--issuer-root NAME PEM` | The same by certificate: the one in the statement has to be under one of these, and name this issuer. Certificates of the same authority for other names do not count. Can be there several times |
| `--issuer-purpose OID` | The certificate has to be for this purpose. Without the option, an extended key usage has to have code signing if there is one |
| `--service-key PEM` | Receipts of this service count. Can be there once for each service |
| `--url URL` | The service that the tools ask. Its keys are those of the first `--service-key`. Without this option no tool uses the network |
| `--allow-classical-signatures` | Signatures count that are not post-quantum (ML-DSA, FIPS 204) |

`scitt-client mcp --help` has the others. **Compare the key of the service first:** a file
that `fetch-keys` wrote is only what the service said. Its operator has to tell you the
thumbprint another way.

Use whole paths, because a program can start its servers in any directory. Keep keys out
of the directories of `--dir`.

## Set up your program

Put your own options in place of those shown. The documentation of your program says
where its settings are.

**Claude Code:**

```text
claude mcp add scitt -- scitt-client mcp --dir /srv/agent/downloads \
  --trust-issuer https://you.example /srv/agent/keys/issuer.pub \
  --service-key /srv/agent/keys/service.pem --url https://log.example
```

**Claude Desktop** (`claude_desktop_config.json`), and most other programs:

```json
{
  "mcpServers": {
    "scitt": {
      "command": "/usr/local/bin/scitt-client",
      "args": [
        "mcp",
        "--dir", "/srv/agent/downloads",
        "--trust-issuer", "https://you.example", "/srv/agent/keys/issuer.pub",
        "--service-key", "/srv/agent/keys/service.pem",
        "--url", "https://log.example"
      ]
    }
  }
}
```

**Cursor** reads the same in `.cursor/mcp.json`.

**Visual Studio Code** (`.vscode/mcp.json`): the same, with `"servers"` in place of
`"mcpServers"`, and with `"type": "stdio"` beside `"command"`.

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.scitt]
command = "/usr/local/bin/scitt-client"
args = [
  "mcp",
  "--dir", "/srv/agent/downloads",
  "--trust-issuer", "https://you.example", "/srv/agent/keys/issuer.pub",
  "--service-key", "/srv/agent/keys/service.pem",
  "--url", "https://log.example",
]
```

A configuration in a project can come from somebody else. Read the options before you
allow it: they say whose keys count.

## The tools

| Tool | What it does | Network |
|---|---|---|
| `scitt_verify_statement` | Checks a statement in a file: issuer, receipts, and a file or digest | No |
| `scitt_inspect_statement` | Shows what a statement says of itself, unchecked | No |
| `scitt_get_entry` | Fetches an entry with a fresh receipt, and checks both | Yes |
| `scitt_find_entries` | Looks for an issuer, a subject or a file in the newest part of the log | Yes |
| `scitt_about_service` | Shows the options of the start, and the keys, the checkpoint and the witnesses that the service names | Yes |
| `scitt_register_statement` | Signs and registers. Only with `--allow-register` | Yes |

Every result has a `verdict`:

| `verdict` | Meaning |
|---|---|
| `verified` | An issuer that you named signed it, and a service that you named registered it. If a file or digest was given, the statement is about that. After a registration: the receipt verifies |
| `not-verified` | A check failed, and `reason` says which one. After a registration: there is no entry, or its receipt does not count |
| `could-not-check` | Nothing is proven. For example you gave no key and no certificate for this issuer, there is no receipt, or a certificate has ended and no receipt says when the statement was registered. Also what only shows something has this verdict |

`keys` says whether the verdict rests on keys that you gave. Keys that a service sends
about itself never lead to `verified`.

The tools check no [proof files](../../crates/scitt-client/README.md#proofs-with-witnesses)
and no signatures of witnesses. For a proof file the answer is `could-not-check` with the
reason `proof-file`: check it yourself with `scitt-client verify --proof`. Such a proof
can also settle a receipt under a withdrawn key, which is `not-verified` here.

`scitt_find_entries` needs the public files of a scitt-server; another service may not
have them. It reads up to 2048 entries in one call, and `searched` says which. **No match
does not mean that there is no entry.** For a whole search keep a copy of the log with
`scitt-server follow`, and look in it with `scitt-server search`.

## Let the agent register

```text
scitt-client mcp --dir /srv/agent/reports \
  --service-key /srv/agent/keys/service.pem --url https://log.example \
  --allow-register --issuer https://you.example --key /srv/agent/keys/agent.pem \
  --allow-subject https://you.example/agent/ \
  --statements-dir /srv/agent/statements --max-entries 5
```

**An entry is for ever.** Nobody can take back what the agent registers, and it is in your
name. Therefore:

- Give the agent a key and an issuer name of its own.
- `--allow-subject` says how a subject has to begin. End it with a separator.
- If the subject has a UUID that tells when it was made, the result says so in `warnings`.
  The entry is there by then, so tell the agent to take random ones, of version 4.
- `--max-entries` is the most statements of one run, 10 without the option. A new start
  begins at 0, and a program can start the server again.
- The same subject and digest are sent once in a run. A second call gets the name of the
  first entry. If your program gives up on a call that takes long, there can be an entry
  all the same. Many programs wait 60 seconds, so `--timeout` is 45 without the option.
- Your key then counts for the name of `--issuer`, as if `--trust-issuer` had it: what the
  agent registers is `verified` when it comes back.
- `--certificates` puts your certificates into the statements, for a service that knows you
  by an authority and not by your key. **They are public for ever**, with the names in them.
  The server does not start with one that has ended or does not name `--issuer`, and signs
  nothing once one ends.
- `--signer-command` and `--public-key` take the place of `--key` for a
  [key in a KMS, an HSM or a smart card](../signers/README.md). The program must not need
  the terminal.
- Let your program ask you before each call of this tool. The tool says that it is
  destructive, but whether you are asked is for that program to decide.

The model never sees the key, its path or the signer command. Each statement is saved with
its receipt in `--statements-dir`. If the answer of the service was lost, the statement
stays there, and `registered` is `unknown`.

## What it does not protect from

- **A text that gives the model orders.** Names and content in a statement come from
  others. They are in `untrusted_text`, cut and with all special characters written out,
  but a model can still follow them. The server limits what such a model can do. In one
  trial a model checked six packages with these tools, over https. It gave the right answer
  for each, and did not follow an order in the subject of one. That was one model, once, and
  it did not try to register anything.
- **An agent that gives data away.** With `--allow-register` a subject and a digest are
  public for ever, and a model can put anything into them. The names of entries that it
  asks for go to the service.
- **A file that changes after the check.** The result is about the bytes that were read.
  Copy the file to a place that nobody else can write to, check it there, and use it there.
- **An agent with a shell.** It can read your keys if your account can. Use another
  account, or a signer that asks you.
- **A certificate that was revoked.** Nobody asks the authority. `not_proven` says
  `revocation` for each statement with certificates.
- **Symbolic links** below `--dir` are refused, also harmless ones.
