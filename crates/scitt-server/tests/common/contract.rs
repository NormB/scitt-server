// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Compares what a log answers with `contract/openapi.json`. Every answer that a
//! test gets with [`Server::send`](super::Server::send) goes through this.

use std::path::Path;
use std::sync::LazyLock;

use serde_json::Value;

use super::Reply;

pub static CONTRACT: LazyLock<Value> = LazyLock::new(|| {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/openapi.json");
    let text = std::fs::read_to_string(file).expect("contract/openapi.json");
    serde_json::from_str(&text).expect("JSON")
});

/// The value, or what its `$ref` leads to.
pub fn resolve(value: &'static Value) -> &'static Value {
    match value["$ref"].as_str() {
        None => value,
        Some(place) => {
            let place = place.strip_prefix('#').expect("a place in the same file");
            CONTRACT.pointer(place).unwrap_or_else(|| panic!("nothing at {place}"))
        }
    }
}

/// The address of the contract that a path belongs to: the one with the most fixed
/// parts. A parameter at the end takes the whole rest, as in the path of a tile.
fn address(path: &str) -> Option<&'static Value> {
    let fits = |template: &str| {
        let (mut parts, mut names) = (path.split('/'), template.split('/').peekable());
        let mut fixed = 0;
        while let Some(name) = names.next() {
            let part = parts.next()?;
            if name.starts_with('{') {
                if names.peek().is_none() {
                    return Some(fixed);
                }
            } else if name == part {
                fixed += 1;
            } else {
                return None;
            }
        }
        parts.next().is_none().then_some(fixed)
    };
    let paths = CONTRACT["paths"].as_object().expect("the paths");
    let found = paths.iter().filter_map(|(template, item)| Some((fits(template)?, item)));
    found.max_by_key(|(fixed, _)| *fixed).map(|(_, item)| item)
}

/// Looks an answer up. The error says what the contract does not have.
pub fn compare(method: &str, target: &str, reply: &Reply) -> Result<(), String> {
    let path = target.split('?').next().unwrap_or_default();
    let is_broken =
        matches!(reply.status, 400 | 414 | 431) && reply.header("content-type").is_none();
    if !path.starts_with('/') || is_broken {
        // The request was no HTTP, or named another place: that is not in the contract.
        return Ok(());
    }
    // HEAD is answered as GET.
    let key = if method == "HEAD" { "get".to_owned() } else { method.to_ascii_lowercase() };
    let operation = address(path).and_then(|item| item.get(&key));
    let status = reply.status.to_string();
    let always = &CONTRACT["x-every-address"];
    let response = match operation {
        Some(operation) => operation["responses"].get(&status),
        None => always.get(&status),
    };
    let response = resolve(response.ok_or_else(|| format!("the status {status}"))?);

    for name in ["Location", "Retry-After", "Cache-Control", "Allow"] {
        let is_named = response["headers"].get(name).is_some();
        if is_named != reply.header(name).is_some() {
            let missing = if is_named { "without" } else { "with" };
            return Err(format!("{status} {missing} the header {name}"));
        }
    }
    let media = reply
        .header("content-type")
        .map(|kind| kind.split(';').next().unwrap_or_default().trim().to_owned());
    let has_media = match &media {
        Some(kind) => response["content"].get(kind).is_some(),
        None => response.get("content").is_none(),
    };
    if !has_media {
        return Err(format!("{status} with the content type {media:?}"));
    }
    if reply.status >= 400 && method != "HEAD" {
        let word = reply.word();
        let words = response["x-words"].as_array().expect("the words");
        if !words.iter().any(|known| *known == word) {
            return Err(format!("{status} with the word {word}"));
        }
    }
    Ok(())
}

/// [`compare`], for an answer that has to be in the contract.
pub fn check(method: &str, target: &str, reply: &Reply) {
    if let Err(what) = compare(method, target, reply) {
        panic!("contract/openapi.json does not have this for {method} {target}: {what}\n{reply:?}");
    }
}
