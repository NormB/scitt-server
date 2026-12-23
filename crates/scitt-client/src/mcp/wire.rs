// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The Model Context Protocol over standard input and output, as far as a server
//! with tools needs it: one JSON-RPC message on each line. Section 20.4 of the
//! specification.
//!
//! It opens nothing and knows no tool, so that the fuzz target `mcp` can take this
//! file as it is.

use std::io::{self, BufRead};

use serde_json::{Map, Value, json};

/// The longest line that is read, in bytes.
pub(crate) const MAX_LINE_LEN: usize = 262_144;

/// How deep arrays and objects can be in each other.
pub(crate) const MAX_DEPTH: usize = 32;

/// The version of the protocol in which every request says its version.
pub(crate) const CURRENT: &str = "2026-07-28";

/// The versions that begin with `initialize`, the newest first. Not 2025-03-26: a server
/// of that one has to take lists of messages.
pub(crate) const WITH_HANDSHAKE: [&str; 3] = ["2025-11-25", "2025-06-18", "2024-11-05"];

const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
/// The code of the protocol for a version that the server does not have.
const UNSUPPORTED_VERSION: i64 = -32022;

/// How long a client can keep the list of tools, in milliseconds. The list does not
/// change while the server runs.
const LIST_TTL: u64 = 3_600_000;

/// The next line without its end, `None` at the end of the input. One that is too
/// long is read to its end and given as an error.
pub(crate) fn next_line(input: &mut impl BufRead) -> io::Result<Option<Result<Vec<u8>, TooLong>>> {
    let mut line = Vec::new();
    let (mut is_long, mut any) = (false, false);
    loop {
        let part = match input.fill_buf() {
            Ok(part) => part,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let end = part.iter().position(|byte| *byte == b'\n');
        let content = &part[..end.unwrap_or(part.len())];
        any |= !part.is_empty();
        is_long |= line.len() + content.len() > MAX_LINE_LEN;
        if !is_long {
            line.extend_from_slice(content);
        }
        let (is_last, used) = (end.is_some() || part.is_empty(), content.len());
        input.consume(used + usize::from(end.is_some()));
        if is_last {
            return Ok(any.then_some(if is_long { Err(TooLong) } else { Ok(line) }));
        }
    }
}

/// A line over [`MAX_LINE_LEN`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TooLong;

/// What to do after a line.
#[derive(Debug, PartialEq)]
pub(crate) enum Step {
    /// Send this.
    Reply(Value),
    /// Run a tool, and answer with [`Call::result`] or [`Call::refuse`].
    Call(Call),
    /// The client does not want the result of the request with this id.
    Cancel(Value),
    Nothing,
}

/// A call of a tool that there is.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Call {
    pub(crate) id: Value,
    pub(crate) name: String,
    pub(crate) arguments: Map<String, Value>,
    reply: Reply,
}

/// What of the protocol an answer depends on.
#[derive(Debug, Clone, PartialEq)]
struct Reply {
    is_current: bool,
    server: Value,
}

impl Reply {
    /// `result` with the members that every result of this version has.
    fn result(&self, id: &Value, mut result: Map<String, Value>) -> Value {
        if self.is_current {
            result.insert("resultType".to_owned(), "complete".into());
            result.insert("_meta".to_owned(), json!({ SERVER_INFO: self.server }));
        }
        json!({ "jsonrpc": "2.0", "id": id, "result": result })
    }

    /// The same for what a client can keep.
    fn lasting(&self, id: &Value, mut result: Map<String, Value>) -> Value {
        if self.is_current {
            result.insert("ttlMs".to_owned(), LIST_TTL.into());
            result.insert("cacheScope".to_owned(), "private".into());
        }
        self.result(id, result)
    }
}

impl Call {
    /// The answer with what the tool found, as data and as the same data in a text.
    pub(crate) fn result(&self, found: &Value, is_error: bool) -> Value {
        let result = object(json!({
            "content": [{ "type": "text", "text": found.to_string() }],
            "structuredContent": found,
            "isError": is_error,
        }));
        self.reply.result(&self.id, result)
    }

    /// The answer to a call that is not run.
    pub(crate) fn refuse(&self, message: &str) -> Value {
        error(&self.id, INVALID_REQUEST, message)
    }
}

/// The state of the protocol: what the server is, and whether there was a
/// handshake.
#[derive(Debug)]
pub(crate) struct Protocol {
    server: Value,
    instructions: String,
    tools: Vec<Value>,
    with_handshake: bool,
}

impl Protocol {
    /// `tools` are as `tools/list` shows them.
    pub(crate) fn new(version: &str, instructions: String, tools: Vec<Value>) -> Self {
        let server = json!({ "name": "scitt-client", "version": version });
        Self { server, instructions, tools, with_handshake: false }
    }

    /// What to do after `line`.
    pub(crate) fn step(&mut self, line: &Result<Vec<u8>, TooLong>) -> Step {
        let Ok(line) = line else {
            let message = format!("a message has at most {MAX_LINE_LEN} bytes");
            return Step::Reply(error(&Value::Null, INVALID_REQUEST, &message));
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            return Step::Nothing;
        }
        if is_too_deep(line) {
            let message = format!("a message has at most {MAX_DEPTH} levels");
            return Step::Reply(error(&Value::Null, INVALID_REQUEST, &message));
        }
        let Ok(message) = serde_json::from_slice::<Value>(line) else {
            return Step::Reply(error(&Value::Null, PARSE_ERROR, "this is not JSON"));
        };
        let Value::Object(mut message) = message else {
            let text = "a message is one JSON object, and not a list of them";
            return Step::Reply(error(&Value::Null, INVALID_REQUEST, text));
        };
        let id = message.remove("id");
        let is_id = |id: &Value| id.is_string() || id.is_i64() || id.is_u64();
        let id_or_null = id.clone().filter(is_id).unwrap_or(Value::Null);
        let invalid = |text| Step::Reply(error(&id_or_null, INVALID_REQUEST, text));
        if message.get("jsonrpc") != Some(&json!("2.0")) {
            return invalid("\"jsonrpc\" has to be \"2.0\"");
        }
        let method = match message.remove("method") {
            Some(Value::String(method)) => method,
            // This server asks nothing, so an answer is to nothing.
            None if message.contains_key("result") || message.contains_key("error") => {
                return Step::Nothing;
            }
            _ => return invalid("there is no method"),
        };
        let params = match message.remove("params") {
            None => Map::new(),
            Some(Value::Object(params)) => params,
            // Nobody waits for an answer to a notification.
            Some(_) if id.is_none() => return Step::Nothing,
            Some(_) => return invalid("\"params\" has to be an object"),
        };
        match id {
            None => Self::notified(&method, params),
            Some(id) if is_id(&id) => self.asked(id, &method, params),
            Some(_) => invalid("the id has to be a text or a whole number"),
        }
    }

    fn notified(method: &str, mut params: Map<String, Value>) -> Step {
        match (method, params.remove("requestId")) {
            ("notifications/cancelled", Some(id)) => Step::Cancel(id),
            _ => Step::Nothing,
        }
    }

    fn asked(&mut self, id: Value, method: &str, mut params: Map<String, Value>) -> Step {
        let meta = params.remove("_meta").unwrap_or_default();
        let version = meta.get(VERSION);
        let is_current = version.is_some();
        if let Some(version) = version {
            if version != CURRENT {
                let mut out = error(&id, UNSUPPORTED_VERSION, "Unsupported protocol version");
                out["error"]["data"] = json!({ "supported": [CURRENT], "requested": version });
                return Step::Reply(out);
            }
            if !meta.get(CAPABILITIES).is_some_and(Value::is_object) {
                let message = format!("\"_meta\" has no object {CAPABILITIES}");
                return Step::Reply(error(&id, INVALID_PARAMS, &message));
            }
        }
        let reply = Reply { is_current, server: self.server.clone() };
        match method {
            "initialize" if !is_current => return Step::Reply(self.initialize(&id, &params)),
            "ping" => return Step::Reply(reply.result(&id, Map::new())),
            _ => {}
        }
        let is_known = matches!(method, "tools/list" | "tools/call" | "server/discover");
        if !is_known {
            return Step::Reply(error(&id, METHOD_NOT_FOUND, "Method not found"));
        }
        if !(is_current || (self.with_handshake && method != "server/discover")) {
            let message = format!(
                "\"_meta\" has no {VERSION}. This server has the version {CURRENT}, and those from \
                 {} to {} after initialize",
                WITH_HANDSHAKE[WITH_HANDSHAKE.len() - 1],
                WITH_HANDSHAKE[0],
            );
            return Step::Reply(error(&id, INVALID_PARAMS, &message));
        }
        match method {
            "tools/list" if params.get("cursor").is_some_and(|cursor| !cursor.is_null()) => {
                // All tools are on the first page, so no cursor came from here.
                Step::Reply(error(&id, INVALID_PARAMS, "there is no such page"))
            }
            "tools/list" => Step::Reply(reply.lasting(&id, object(json!({ "tools": self.tools })))),
            "server/discover" => {
                let result = json!({
                    "supportedVersions": [CURRENT],
                    "capabilities": { "tools": {} },
                    "instructions": self.instructions,
                });
                Step::Reply(reply.lasting(&id, object(result)))
            }
            _ => self.call(id, params, reply),
        }
    }

    fn initialize(&mut self, id: &Value, params: &Map<String, Value>) -> Value {
        let Some(Value::String(asked)) = params.get("protocolVersion") else {
            return error(id, INVALID_PARAMS, "there is no protocolVersion");
        };
        self.with_handshake = true;
        // One that is not known here is answered with the newest, and the client
        // decides.
        let version = WITH_HANDSHAKE.iter().find(|version| *version == asked);
        json!({ "jsonrpc": "2.0", "id": id, "result": {
            "protocolVersion": version.unwrap_or(&WITH_HANDSHAKE[0]),
            "capabilities": { "tools": {} },
            "serverInfo": self.server,
            "instructions": self.instructions,
        }})
    }

    fn call(&self, id: Value, mut params: Map<String, Value>, reply: Reply) -> Step {
        let Some(Value::String(name)) = params.remove("name") else {
            return Step::Reply(error(&id, INVALID_PARAMS, "there is no name of a tool"));
        };
        if !self.tools.iter().any(|tool| tool["name"] == name.as_str()) {
            return Step::Reply(error(&id, INVALID_PARAMS, "Unknown tool"));
        }
        let arguments = match params.remove("arguments") {
            None => Map::new(),
            Some(Value::Object(arguments)) => arguments,
            Some(_) => {
                return Step::Reply(error(
                    &id,
                    INVALID_PARAMS,
                    "\"arguments\" has to be an object",
                ));
            }
        };
        Step::Call(Call { id, name, arguments, reply })
    }
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(members) => members,
        _ => Map::new(),
    }
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Whether arrays and objects are more than [`MAX_DEPTH`] deep, before anything is
/// built from them.
fn is_too_deep(json: &[u8]) -> bool {
    let (mut depth, mut in_text, mut is_escaped) = (0_usize, false, false);
    for byte in json {
        match byte {
            _ if is_escaped => is_escaped = false,
            b'\\' if in_text => is_escaped = true,
            b'"' => in_text = !in_text,
            _ if in_text => {}
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protocol() -> Protocol {
        Protocol::new("1.2.3", "what to know".to_owned(), vec![json!({ "name": "tool" })])
    }

    fn step(protocol: &mut Protocol, message: &Value) -> Step {
        protocol.step(&Ok(message.to_string().into_bytes()))
    }

    fn reply(protocol: &mut Protocol, message: &Value) -> Value {
        match step(protocol, message) {
            Step::Reply(reply) => reply,
            other => panic!("{message}: {other:?}"),
        }
    }

    /// A request of the current version.
    fn current(method: &str, params: Value) -> Value {
        let mut params = object(params);
        params.insert("_meta".to_owned(), json!({ VERSION: CURRENT, CAPABILITIES: {} }));
        json!({ "jsonrpc": "2.0", "id": "a", "method": method, "params": params })
    }

    fn initialize(version: &str) -> Value {
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": version, "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" },
        }})
    }

    /// MCP-101.
    #[test]
    fn every_request_of_the_current_version_stands_alone() {
        let mut protocol = protocol();
        let found = reply(&mut protocol, &current("tools/list", json!({})));
        assert_eq!(found["id"], "a");
        let result = &found["result"];
        assert_eq!(result["tools"], json!([{ "name": "tool" }]));
        assert_eq!(
            (&result["resultType"], &result["cacheScope"]),
            (&json!("complete"), &json!("private"))
        );
        assert!(result["ttlMs"].is_u64());
        assert_eq!(
            result["_meta"][SERVER_INFO],
            json!({ "name": "scitt-client", "version": "1.2.3" })
        );
        let found = reply(&mut protocol, &current("server/discover", json!({})));
        assert_eq!(found["result"]["supportedVersions"], json!([CURRENT]));
        assert_eq!(found["result"]["instructions"], "what to know");

        // One that says no version is wrong, also after others that did.
        let bare = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
        assert_eq!(reply(&mut protocol, &bare)["error"]["code"], INVALID_PARAMS);
        let mut other = current("tools/list", json!({}));
        other["params"]["_meta"][VERSION] = "1900-01-01".into();
        let found = reply(&mut protocol, &other);
        assert_eq!(found["error"]["code"], UNSUPPORTED_VERSION);
        assert_eq!(
            found["error"]["data"],
            json!({ "supported": [CURRENT], "requested": "1900-01-01" })
        );
        let mut other = current("tools/list", json!({}));
        object(other["params"]["_meta"].take());
        other["params"]["_meta"] = json!({ VERSION: CURRENT });
        assert_eq!(reply(&mut protocol, &other)["error"]["code"], INVALID_PARAMS);
    }

    /// MCP-102.
    #[test]
    fn older_clients_begin_with_a_handshake() {
        for version in WITH_HANDSHAKE {
            let mut protocol = protocol();
            let found = reply(&mut protocol, &initialize(version));
            assert_eq!(found["result"]["protocolVersion"], version);
            assert_eq!(found["result"]["capabilities"], json!({ "tools": {} }));
            let ready = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
            assert_eq!(step(&mut protocol, &ready), Step::Nothing);
            let list = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
            // Without the members that such a client does not know.
            let expected = json!({ "tools": [{ "name": "tool" }] });
            assert_eq!(reply(&mut protocol, &list)["result"], expected);
        }
        for unknown in ["2099-01-01", "2025-03-26", CURRENT] {
            let found = reply(&mut protocol(), &initialize(unknown));
            assert_eq!(found["result"]["protocolVersion"], WITH_HANDSHAKE[0], "{unknown}");
        }
    }

    /// MCP-103.
    #[test]
    fn a_wrong_message_is_answered_and_a_notification_is_not() {
        let codes = [
            (json!({ "jsonrpc": "2.0", "id": 1, "method": "no/such" }), METHOD_NOT_FOUND),
            (current("resources/list", json!({})), METHOD_NOT_FOUND),
            // Not a method of this version.
            (current("initialize", json!({})), METHOD_NOT_FOUND),
            (current("tools/call", json!({ "name": "other" })), INVALID_PARAMS),
            (current("tools/call", json!({})), INVALID_PARAMS),
            (current("tools/call", json!({ "name": "tool", "arguments": [] })), INVALID_PARAMS),
            (current("tools/list", json!({ "cursor": "2" })), INVALID_PARAMS),
            (json!({ "id": 1, "method": "ping" }), INVALID_REQUEST),
            (json!({ "jsonrpc": "2.0", "id": 1 }), INVALID_REQUEST),
            (json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }), INVALID_REQUEST),
            (json!({ "jsonrpc": "2.0", "id": 1.5, "method": "ping" }), INVALID_REQUEST),
            (json!({ "jsonrpc": "2.0", "id": 1, "method": "ping", "params": [] }), INVALID_REQUEST),
            (json!([{ "jsonrpc": "2.0", "id": 1, "method": "ping" }]), INVALID_REQUEST),
            (json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }), INVALID_PARAMS),
        ];
        for (message, code) in codes {
            assert_eq!(reply(&mut protocol(), &message)["error"]["code"], code, "{message}");
        }
        for silent in [
            json!({ "jsonrpc": "2.0", "method": "no/such" }),
            json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "tool" } }),
            json!({ "jsonrpc": "2.0", "id": 1, "result": {} }),
            json!({ "jsonrpc": "2.0", "method": "notifications/cancelled" }),
            json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": [7] }),
        ] {
            assert_eq!(step(&mut protocol(), &silent), Step::Nothing, "{silent}");
        }
        assert_eq!(protocol().step(&Ok(b" \r".to_vec())), Step::Nothing);
        for text in ["{", "\u{feff}{}", "{\"id\":1}x"] {
            let Step::Reply(reply) = protocol().step(&Ok(text.into())) else { panic!("{text}") };
            assert_eq!(
                (&reply["error"]["code"], &reply["id"]),
                (&json!(PARSE_ERROR), &Value::Null)
            );
        }
        let ping = json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" });
        assert_eq!(
            reply(&mut protocol(), &ping),
            json!({ "jsonrpc": "2.0", "id": 7, "result": {} })
        );
        let cancel = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": { "requestId": 7 } });
        assert_eq!(step(&mut protocol(), &cancel), Step::Cancel(json!(7)));
    }

    /// MCP-104.
    #[test]
    fn a_message_has_a_length_and_a_depth() {
        let nested = |levels: usize| {
            let text = "[".repeat(levels - 2) + &"]".repeat(levels - 2);
            format!("{{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"params\":{{\"[[\\\"[\":{text}}}}}")
        };
        assert_eq!(protocol().step(&Ok(nested(MAX_DEPTH).into())), Step::Nothing);
        for text in [nested(MAX_DEPTH + 1), "[".repeat(MAX_LINE_LEN)] {
            let Step::Reply(reply) = protocol().step(&Ok(text.into())) else { panic!("a reply") };
            assert_eq!(reply["error"]["code"], INVALID_REQUEST);
        }

        let longest = "x".repeat(MAX_LINE_LEN);
        let text = format!("a\n\n{longest}\n{longest}y\nb");
        // Pieces of a prime length, so that a line is in several.
        let mut input = io::BufReader::with_capacity(4_093, text.as_bytes());
        let mut next = || next_line(&mut input).expect("a text in memory");
        assert_eq!(next(), Some(Ok(b"a".to_vec())));
        assert_eq!(next(), Some(Ok(Vec::new())));
        assert_eq!(next(), Some(Ok(longest.clone().into())));
        assert_eq!(next(), Some(Err(TooLong)));
        assert_eq!(next(), Some(Ok(b"b".to_vec())), "the next line is read as usual");
        assert_eq!(next(), None);
        assert!(matches!(protocol().step(&Err(TooLong)), Step::Reply(_)));
    }
}
