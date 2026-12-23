// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! `scitt-client mcp` with the client of rmcp, the official MCP library for Rust.
//! scripts/interop.sh builds the program and names it in `SCITT_CLIENT`.

use std::process::Stdio;

use rmcp::ClientServiceExt as _;
use rmcp::model::{CallToolRequestParams, ProtocolVersion};
use rmcp::service::ClientLifecycleMode;
use rmcp::transport::TokioChildProcess;
use serde_json::json;
use tokio::process::Command;

fn version(text: &str) -> ProtocolVersion {
    serde_json::from_value(json!(text)).expect("a version")
}

#[tokio::test]
async fn the_official_client_finds_and_calls_the_tools() {
    let current = || vec![version("2026-07-28")];
    let ways = [
        ClientLifecycleMode::Discover { preferred_versions: current() },
        ClientLifecycleMode::Initialize,
        ClientLifecycleMode::Auto { preferred_versions: current(), legacy_version: None },
    ];
    let program = std::env::var("SCITT_CLIENT").expect("scripts/interop.sh names the program");
    for way in ways {
        let label = format!("{way:?}");
        let mut command = Command::new(&program);
        command.args(["mcp", "--dir", "."]);
        let (transport, _) =
            TokioChildProcess::builder(command).stderr(Stdio::null()).spawn().expect("a process");
        let client = ().serve_with_lifecycle(transport, way).await.expect(&label);

        let tools = client.list_all_tools().await.expect(&label);
        let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_ref()).collect();
        assert_eq!(names.first(), Some(&"scitt_verify_statement"), "{label}");
        assert_eq!(names.len(), 5, "{label}");
        let hints = tools[0].annotations.as_ref().expect("hints");
        assert_eq!(hints.read_only_hint, Some(true));

        let call = |name: &'static str, arguments: serde_json::Value| {
            let arguments = arguments.as_object().cloned().expect("an object");
            client.call_tool(CallToolRequestParams::new(name).with_arguments(arguments))
        };
        let found = call("scitt_about_service", json!({})).await.expect(&label);
        assert_eq!(found.is_error, Some(false), "{label}");
        let content = found.structured_content.expect("a result");
        assert_eq!(content["verdict"], "could-not-check");
        // An error of the tool, which the model sees, and one of the protocol.
        let found = call("scitt_inspect_statement", json!({ "statement": "../x" })).await;
        assert_eq!(found.expect(&label).is_error, Some(true), "{label}");
        assert!(call("scitt_register_statement", json!({})).await.is_err(), "{label}");
        client.cancel().await.expect(&label);
    }
}
