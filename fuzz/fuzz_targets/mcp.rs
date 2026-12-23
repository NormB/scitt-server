// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! What an MCP client writes, line after line, and a file with statements of a
//! service: nothing makes the program panic, an answer is one line with the parts that
//! JSON-RPC wants, and only a tool that is there is called.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

#[path = "../../crates/scitt-client/src/mcp/bundle.rs"]
mod bundle;
#[path = "../../crates/scitt-client/src/mcp/wire.rs"]
mod wire;

use wire::{Protocol, Step};

fn check(reply: &Value) {
    assert!(!reply.to_string().contains('\n'), "one line");
    assert_eq!(reply["jsonrpc"], "2.0");
    assert!(reply.get("result").is_some() != reply.get("error").is_some(), "{reply}");
}

fuzz_target!(|bytes: &[u8]| {
    let mut input = bytes;
    let tools = vec![json!({ "name": "tool" })];
    let mut protocol = Protocol::new("1", String::new(), tools);
    while let Some(line) = wire::next_line(&mut input).expect("a text in memory") {
        match protocol.step(&line) {
            Step::Reply(reply) => check(&reply),
            Step::Call(call) => {
                assert_eq!(call.name, "tool");
                assert!(call.id.is_string() || call.id.is_i64() || call.id.is_u64());
                check(&call.result(&json!({ "is": "it" }), false));
                check(&call.refuse("no"));
            }
            Step::Cancel(_) | Step::Nothing => {}
        }
    }
    if let Some(entries) = bundle::read(bytes) {
        assert!(entries.len() <= bundle::LEN);
        let len: usize = entries.iter().filter_map(|entry| entry.1).map(<[u8]>::len).sum();
        assert!(len <= bytes.len(), "each is a part of the input");
    }
});
