+++
title = "Connect an AI agent"
description = "Give an agent tools to check a file before it uses it and, if you allow it, to register what it did."
weight = 38

[extra]
group = "how-to"
+++

An agent that downloads files can check with these tools who signed a file and whether it was
changed. If you allow it, it can also register what it did, so that others can check its reports
later. `scitt-client mcp` is a server of the
[Model Context Protocol](https://modelcontextprotocol.io/) (MCP): the program with the agent starts
it and speaks to it on standard input and output. It opens no port, and the agent never sees a key.

This page goes on from [get started](@/docs/getting-started.md): the service runs at
`https://localhost:8443`, and you have `release.statement` and `release.receipt`.

## 1. Two directories

One directory has the files that the agent may read. The other has the keys that you trust, and the
agent does not see it:

```sh
mkdir -p agent/files agent/keys
echo "the content of version 2.1" > agent/files/release.txt
cp release.statement release.receipt agent/files/
cp issuer.pem.pub log/receipt-public-key.pem tls/ca.pem agent/keys/
```

| File in `agent/keys` | Where you get it for another service | Option |
|---|---|---|
| `issuer.pem.pub` | From the [issuer](@/docs/glossary.md#issuer) whose files you want to check | `--trust-issuer NAME FILE` |
| `receipt-public-key.pem` | From the operator of the service. [Compare its thumbprint](@/docs/keys.md) | `--service-key` |
| `ca.pem` | Only for a certificate that you made yourself | `--ca` |

## 2. The configuration

Most programs read this form. All paths have to be whole ones, because the program can start the
server in any directory. Here the shell fills them in:

```sh
cat > mcp.json <<END
{
  "mcpServers": {
    "scitt": {
      "command": "$(command -v scitt-client)",
      "args": [
        "mcp",
        "--dir", "$PWD/agent/files",
        "--trust-issuer", "https://issuer.example", "$PWD/agent/keys/issuer.pem.pub",
        "--service-key", "$PWD/agent/keys/receipt-public-key.pem",
        "--url", "https://localhost:8443",
        "--ca", "$PWD/agent/keys/ca.pem"
      ]
    }
  }
}
END
jq -r '.mcpServers.scitt.args[2]' mcp.json
```

```text
/<your directory>/agent/files
```

Without `--url` and `--ca` the tools check files and use no network.

## 3. Try it without an agent

Ask the server by hand, with the command of your configuration. This sends what a program sends: a
greeting, and then the call of a tool.

```sh
jq -r '.mcpServers.scitt | [.command] + .args | @sh' mcp.json > start.sh
cat > ask.jsonl <<'END'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"by-hand","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scitt_verify_statement","arguments":{"statement":"release.statement","receipts":["release.receipt"],"file":"release.txt"}}}
END
(cat ask.jsonl; sleep 2) | sh start.sh > answers.jsonl
jq 'select(.id == 2) | .result.structuredContent | {verdict, reason, proven}' answers.jsonl
```

```text
{
  "verdict": "verified",
  "reason": "all-checks-passed",
  "proven": [
    "issuer-signature",
    "file",
    "registered"
  ]
}
```

The server ends when its input ends, also in the middle of an answer. That is why `sleep 2` keeps
the input open.

Now change the file and ask again:

```sh
echo "something else" > agent/files/release.txt
(cat ask.jsonl; sleep 2) | sh start.sh > answers.jsonl
jq -r 'select(.id == 2) | .result.structuredContent | .verdict, .explanation' answers.jsonl
```

```text
not-verified
The file is NOT the one that this statement is about.
```

## 4. Give it to your program

| Program | How |
|---|---|
| Most programs | Put `scitt` into `mcpServers` of their settings file, and start the program again |
| Cursor | The same in `.cursor/mcp.json` |
| Visual Studio Code | In `.vscode/mcp.json`, with `servers` in place of `mcpServers` and with `"type": "stdio"` beside `command` |
| Codex | [As TOML](https://github.com/NormB/scitt-server/blob/main/docs/mcp/README.md#set-up-your-program) in `~/.codex/config.toml` |

The [list on GitHub](https://github.com/NormB/scitt-server/blob/main/docs/mcp/README.md#set-up-your-program)
has the file or the command for more programs. If a command wants the server as JSON on its line, this
prints it: `jq -c .mcpServers.scitt mcp.json`.

Then ask the agent, for example:

> Check release.txt with release.statement and release.receipt before you use it. Who signed it?

It should call `scitt_verify_statement` and tell you the verdict. If it answers without a call, it
did not check anything.

**Read a configuration that came with a project before you allow it.** It says whose keys count.

## The tools

| Tool | What it does | Network |
|---|---|---|
| `scitt_verify_statement` | Checks a statement: issuer, receipts, and a file or digest | No |
| `scitt_inspect_statement` | Shows what a statement says of itself, unchecked | No |
| `scitt_get_entry` | Fetches an entry with a fresh receipt, and checks both | Yes |
| `scitt_find_entries` | Looks for an issuer, a subject or a file in the newest part of the log. No match does not mean that there is no entry | Yes |
| `scitt_about_service` | Shows the options of the start, and what the service says of itself | Yes |
| `scitt_register_statement` | Signs and registers. Only with `--allow-register` | Yes |

Each result has a `verdict`:

| `verdict` | Meaning |
|---|---|
| `verified` | An issuer that you named signed it, and a service that you named registered it. Only keys and certificates that you gave lead to this |
| `not-verified` | A check failed. `reason` and `explanation` say which one |
| `could-not-check` | Nothing is proven. **The three tools that only show or find something always say this**, also when they did their work |

## Let it register

**An entry is for ever, and it is in your name.** So give the agent a key and a name of its own,
and say how each subject has to begin:

```sh
mkdir agent/statements
scitt-client keygen --out agent/keys/agent.pem >/dev/null
(head -n 2 ask.jsonl; echo '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'; sleep 1) |
  scitt-client mcp --dir agent/files \
    --service-key agent/keys/receipt-public-key.pem \
    --url https://localhost:8443 --ca agent/keys/ca.pem \
    --allow-register --issuer https://agent.example --key agent/keys/agent.pem \
    --allow-subject urn:example:agent: \
    --statements-dir agent/statements --max-entries 5 |
  jq -r 'select(.id == 2) | .result.tools[-1].name'
```

```text
scitt_register_statement
```

That is the list of the tools, and nothing was registered. To use it, put these options into `args`
with whole paths, and let the new issuer in: the operator of the service
[admits it](@/docs/policy.md) with `agent.pem.pub`.

- End `--allow-subject` with a separator such as `:` or `/`.
- `--max-entries` is for one run, and 10 without the option. The program can start the server again.
- The same subject and digest are sent once in a run.
- Each statement is kept with its receipt in `--statements-dir`.
- `--certificates` is for a service that knows you by a
  [certificate](@/docs/issuer-certificates.md). **It is public for ever.**
- Let your program ask you before each call of this tool.

## What it does not protect from

- **A text that gives the model orders.** Names in a statement come from others. They are
  marked as such, and a model can still follow them. In one trial a model checked six packages
  with these tools. It gave the right answer for each, and did not follow an order in the
  subject of one. That was one model, once, and it did not try to register anything.
- **An agent that gives data away.** With `--allow-register` a subject and a digest are public
  for ever.
- **A file that changes after the check.** Copy it to a place that nobody else can write to,
  check it there, and use it there.
- **An agent with a shell.** It can read your keys if your account can. Use another account, or
  a [key in a device](@/docs/signers.md).

## If it does not work

- **The program shows no tools.** Run the command from step 3. If the server cannot start, it says
  why on standard error, and programs often hide that text.
- **`could-not-check` for a statement**: you named no key for its issuer, or no receipt was given.
  `explanation` says which.
- **`could-not-check` with the reason `proof-file`**: the tools check no
  [proofs](@/docs/proofs.md) with witnesses. Check it yourself with `scitt-client verify --proof`.
- **A file is not found**: names are looked up below `--dir`, and symbolic links are refused.
- Everything about the connection: [when something goes wrong](@/docs/errors.md).

## Next

- [Every option of `scitt-client mcp`](@/docs/client.md#scitt-client-mcp).
- [Let the agent's issuer in](@/docs/policy.md).
