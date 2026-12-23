+++
title = "Connect an AI agent"
description = "Give an agent tools to check signed statements and, if you allow it, to register its own."
weight = 36

[extra]
group = "how-to"
+++

`scitt-client mcp` gives an AI agent tools to check statements before it uses a file, and to
record what it did. It is a server of the
[Model Context Protocol](https://modelcontextprotocol.io/) on standard input and output: the
program with the agent starts it, and no port is opened. The agent never sees a key.

## Connect it

Most programs read their servers from a file in JSON. Use whole paths, and put your own in
place of these:

```json
{
  "mcpServers": {
    "scitt": {
      "command": "/usr/local/bin/scitt-client",
      "args": [
        "mcp",
        "--dir", "/srv/agent/downloads",
        "--trust-issuer", "https://issuer.example", "/srv/agent/keys/issuer.pub",
        "--service-key", "/srv/agent/keys/service.pem",
        "--url", "https://log.example"
      ]
    }
  }
}
```

[Tools for an AI agent](https://github.com/NormB/scitt-server/blob/main/docs/mcp/README.md)
has the form for other programs.

- `--trust-issuer` and `--service-key` say whose signatures count. **Compare the key of the
  service first**: what `fetch-keys` wrote is only what the service said.
- `--dir` names the files that the tools can read. Keep keys out of it.
- Without `--url` no tool uses the network.

## What the agent can do

| Tool | What it does | Network |
|---|---|---|
| `scitt_verify_statement` | Checks a statement: issuer, receipts, and a file or digest | No |
| `scitt_inspect_statement` | Shows what a statement says of itself, unchecked | No |
| `scitt_get_entry` | Fetches an entry with a fresh receipt, and checks both | Yes |
| `scitt_find_entries` | Looks for an issuer or a subject in the newest part of the log. No match does not mean that there is no entry | Yes |
| `scitt_about_service` | Shows the options of the start, and what the service says of itself | Yes |
| `scitt_register_statement` | Signs and registers. Only with `--allow-register` | Yes |

Each result has a `verdict`: `verified`, `not-verified` or `could-not-check`. Only keys that
you gave lead to `verified`.

## Let it register

**An entry is for ever, and it is in your name.** So the agent can do it only if you say how:

<!-- docs-test: skip an agent starts it -->
```sh
scitt-client mcp --dir /srv/agent/reports \
  --service-key /srv/agent/keys/service.pem --url https://log.example \
  --allow-register --issuer https://issuer.example --key /srv/agent/keys/agent.pem \
  --allow-subject https://issuer.example/agent/ \
  --statements-dir /srv/agent/statements --max-entries 5
```

- Give the agent a key and an issuer name of its own.
- `--allow-subject` says how a subject has to begin. End it with a separator.
- `--max-entries` is for one run. The program can start the server again.
- Let your program ask you before each call of this tool.

## What it does not protect from

- **A text that gives the model orders.** Names in a statement come from others. They are
  marked as such, and a model can still follow them.
- **An agent that gives data away.** With `--allow-register` a subject and a digest are public
  for ever.
- **An agent with a shell.** It can read your keys if your account can. Use another account, or
  a [key in a device](@/docs/signers.md).
