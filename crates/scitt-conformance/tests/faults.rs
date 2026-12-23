// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Every check fails at a service with a fault that it looks for, and at that
//! service no other check fails (CNF-110).

mod common;

use std::collections::BTreeSet;

use ciborium::Value;
use common::{Behavior, Reply, Request, Service, remove, set};

/// The checks that have to fail, the options, and the service.
type Fault = (&'static [&'static str], &'static [&'static str], Behavior);

fn is_problem(reply: &Reply) -> bool {
    reply.status >= 400
}

fn is_key_set(request: &Request) -> bool {
    request.path == "/.well-known/scitt-keys"
}

fn is_single_key(request: &Request) -> bool {
    request.path.starts_with("/.well-known/scitt-keys/")
}

fn usual() -> Behavior {
    Behavior::default()
}

fn running() -> Behavior {
    Behavior { running: true, ..usual() }
}

fn reply(change: fn(&Request, &mut Reply)) -> Behavior {
    Behavior { reply: change, ..usual() }
}

#[expect(clippy::too_many_lines, reason = "a list")]
fn of_keys() -> Vec<Fault> {
    vec![
        (
            &["keys-status"],
            &[],
            // The single keys are still there, so the receipts are checked.
            reply(|request, reply| {
                if is_key_set(request) {
                    *reply = Reply::problem(404, "Not Found");
                }
            }),
        ),
        (
            &["keys-media-type"],
            &[],
            reply(|request, reply| {
                if is_key_set(request) {
                    reply.header("Content-Type", "application/cose-key-set");
                }
            }),
        ),
        (
            &["keys-set"],
            &[],
            // One that is no key, after the good one.
            reply(|request, reply| {
                if is_key_set(request) {
                    reply.body[0] += 1;
                    reply.body.push(0);
                }
            }),
        ),
        (
            &["keys-set"],
            &[],
            reply(|request, reply| {
                if is_key_set(request) {
                    reply.body = vec![0x80];
                }
            }),
        ),
        (
            &["keys-usable"],
            &[],
            Behavior { key: |key| set(key, -2, Value::Bytes(vec![1; 31])), ..usual() },
        ),
        (&["keys-usable"], &[], Behavior { key: |key| remove(key, -3), ..usual() }),
        (
            &["keys-public"],
            &[],
            Behavior { key: |key| set(key, -4, Value::Bytes(vec![1; 32])), ..usual() },
        ),
        (&["keys-thumbprint"], &[], Behavior { kids: &[b"\xff\x00"], ..usual() }),
        (
            // One URL is the base64url form of the first and the second itself.
            &["keys-thumbprint", "keys-distinct", "key-same"],
            &[],
            Behavior { kids: &[b"kid", b"a2lk"], ..usual() },
        ),
        (
            &["key-base64url"],
            &[],
            Behavior {
                reply: |request, reply| {
                    if is_single_key(request) {
                        *reply = Reply::problem(404, "No such key");
                    }
                },
                ..usual()
            },
        ),
        (
            &["keys-thumbprint", "key-raw"],
            &[],
            Behavior {
                kids: &[b"kid-1"],
                reply: |request, reply| {
                    if request.path.ends_with("/kid-1") {
                        *reply = Reply::problem(404, "No such key");
                    }
                },
                ..usual()
            },
        ),
        (
            &["key-media-type"],
            &[],
            reply(|request, reply| {
                if is_single_key(request) && reply.status == 200 {
                    reply.header("Content-Type", "application/cose-key");
                }
            }),
        ),
        (
            &["key-same"],
            &[],
            // A set with the one key in it.
            reply(|request, reply| {
                if is_single_key(request) && reply.status == 200 {
                    reply.body.insert(0, 0x81);
                }
            }),
        ),
        (
            &["key-same"],
            &[],
            reply(|request, reply| {
                if is_single_key(request) && reply.status == 200 {
                    reply.change_map(|key| set(key, -2, Value::Bytes(vec![1; 32])));
                }
            }),
        ),
        (
            &["key-unknown"],
            &[],
            reply(|request, reply| {
                if is_single_key(request) && reply.status == 404 {
                    reply.status = 400;
                }
            }),
        ),
    ]
}

#[expect(clippy::too_many_lines, reason = "a list")]
fn of_registration() -> Vec<Fault> {
    vec![
        (
            &["register-status"],
            &[],
            reply(|_, reply| {
                if reply.status == 201 {
                    reply.status = 200;
                }
            }),
        ),
        (
            &["register-location"],
            &[],
            reply(|_, reply| {
                if reply.status == 201 {
                    reply.drop_header("Location");
                }
            }),
        ),
        (
            &["register-location"],
            &[],
            Behavior {
                reply: |request, reply| {
                    if request.method == "POST" && reply.status == 202 {
                        reply.drop_header("Location");
                    }
                },
                ..running()
            },
        ),
        (
            &["register-media-type"],
            &[],
            reply(|_, reply| {
                if reply.status == 201 {
                    reply.header("Content-Type", "application/cbor");
                }
            }),
        ),
        (
            &["register-same-location"],
            &[],
            Behavior {
                reply: |_, reply| {
                    if reply.status == 201 {
                        let same = &reply.headers.iter().find(|(name, _)| *name == "Location");
                        let other = format!("{}?again", same.expect("a Location").1);
                        reply.header("Location", other);
                    }
                },
                ..running()
            },
        ),
        (
            &["resolve-status"],
            &[],
            reply(|request, reply| {
                if request.is_for_receipt(reply) {
                    *reply = Reply::problem(404, "Not Found");
                }
            }),
        ),
        (
            // As before RFC 10103, while it is running.
            &["resolve-status"],
            &[],
            Behavior {
                reply: |_, reply| {
                    if reply.status == 204 {
                        reply.status = 302;
                    }
                },
                ..running()
            },
        ),
        (
            &["resolve-media-type"],
            &[],
            reply(|request, reply| {
                if request.is_for_receipt(reply) {
                    reply.header("Content-Type", "application/octet-stream");
                }
            }),
        ),
        (
            &["resolve-no-store"],
            &[],
            Behavior {
                reply: |_, reply| {
                    if reply.status == 204 {
                        reply.header("Cache-Control", "max-age=60");
                    }
                },
                ..running()
            },
        ),
        (
            &["entry-unknown"],
            &[],
            reply(|request, reply| {
                if request.path.starts_with("/entries/") && is_problem(reply) {
                    reply.status = 500;
                }
            }),
        ),
    ]
}

fn of_receipts() -> Vec<Fault> {
    fn is_receipt(request: &Request, reply: &Reply) -> bool {
        reply.status == 201 || request.is_for_receipt(reply)
    }
    vec![
        (
            &["receipt-tagged"],
            &[],
            reply(|request, reply| {
                if is_receipt(request, reply) {
                    reply.body.remove(0);
                }
            }),
        ),
        (&["receipt-headers"], &[], Behavior { protected: |map| remove(map, 1), ..usual() }),
        (&["receipt-headers"], &[], Behavior { protected: |map| remove(map, 395), ..usual() }),
        (&["receipt-proof"], &[], Behavior { unprotected: |map| remove(map, 396), ..usual() }),
        (
            &["receipt-claims"],
            &[],
            Behavior {
                protected: |map| {
                    let claims = Value::Map(vec![(1.into(), "https://log.example".into())]);
                    set(map, 15, claims);
                },
                ..usual()
            },
        ),
        (&["receipt-kid"], &[], Behavior { protected: |map| remove(map, 4), ..usual() }),
        (
            &["receipt-kid"],
            &[],
            Behavior { protected: |map| set(map, 4, Value::Bytes(vec![1])), ..usual() },
        ),
        (
            &["receipt-verifies"],
            &[],
            reply(|request, reply| {
                if is_receipt(request, reply) {
                    *reply.body.last_mut().expect("a signature") ^= 1;
                }
            }),
        ),
        // Only the one that is asked for later is wrong.
        (
            &["receipt-verifies"],
            &[],
            reply(|request, reply| {
                if request.is_for_receipt(reply) {
                    *reply.body.last_mut().expect("a signature") ^= 1;
                }
            }),
        ),
        (
            &["receipt-verifies"],
            &["--entry-rule", "sha256"],
            Behavior { entry: <[u8]>::to_vec, ..usual() },
        ),
        (&["receipt-verifies"], &["--entry-rule", "bytes"], usual()),
    ]
}

fn of_refusals() -> Vec<Fault> {
    let accepts = |accepts| Behavior { accepts, ..usual() };
    vec![
        (&["refused-malformed"], &[], accepts("malformed")),
        (
            // It ends the connection.
            &["refused-malformed"],
            &[],
            reply(|request, reply| {
                if request.body == b"\xa0" {
                    reply.status = 0;
                }
            }),
        ),
        (&["refused-signature"], &[], accepts("signature")),
        (&["refused-algorithm"], &[], accepts("algorithm")),
        (&["refused-no-payload"], &[], accepts("no payload")),
        (&["refused-headers"], &[], accepts("headers")),
        (
            &["refused-4xx"],
            &[],
            reply(|request, reply| {
                if request.method == "POST" && is_problem(reply) {
                    reply.status = 500;
                }
            }),
        ),
        (
            &["problem-media-type"],
            &[],
            reply(|_, reply| {
                if is_problem(reply) {
                    reply.header("Content-Type", "application/problem+json");
                }
            }),
        ),
        (
            &["problem-object"],
            &[],
            reply(|_, reply| {
                if is_problem(reply) {
                    reply.body = b"{}".to_vec();
                }
            }),
        ),
        (
            &["problem-title"],
            &[],
            reply(|_, reply| {
                if is_problem(reply) {
                    reply.change_map(|problem| remove(problem, -1));
                }
            }),
        ),
        (
            &["problem-detail"],
            &[],
            reply(|_, reply| {
                if is_problem(reply) {
                    reply.change_map(|problem| set(problem, -2, 7.into()));
                }
            }),
        ),
        (
            &["retry-after"],
            &[],
            reply(|_, reply| {
                if is_problem(reply) {
                    reply.header("Retry-After", "soon");
                }
            }),
        ),
        (
            &["rate-limit"],
            &["--rate-limit-requests", "20"],
            reply(|request, reply| {
                if request.before > 10 {
                    *reply = Reply::problem(403, "Too fast");
                }
            }),
        ),
    ]
}

#[test]
fn each_fault_is_found_and_nothing_else() {
    let list = common::command(&["--list"]).output().expect("it runs");
    let list = String::from_utf8(list.stdout).expect("UTF-8");
    let names = list.lines().take_while(|line| !line.is_empty());
    let names = names.filter(|line| !line.starts_with(' '));
    let mut open: BTreeSet<_> = names.filter_map(|line| line.split(' ').next()).collect();
    assert_eq!(open.len(), 39, "{open:?}");
    // It has a test of its own below.
    open.remove("transport");

    for faults in [of_keys(), of_registration(), of_receipts(), of_refusals()] {
        for (number, (expected, options, behavior)) in faults.into_iter().enumerate() {
            let service = Service::start(behavior);
            let ended = service.test(&[&["--strict", "--timeout", "5"], options].concat());
            assert_eq!(ended.checks("fail"), expected, "{number}: {ended:#?}");
            assert_eq!(ended.status, 1, "{number}: {expected:?}");
            for name in expected {
                open.remove(name);
            }
        }
    }
    assert!(open.is_empty(), "no service has a fault for {open:?}");
}

#[test]
fn http_to_this_machine_needs_an_option_and_gives_a_warning() {
    let service = Service::start(usual());
    let output = common::command(&["--url", &service.url()]).output().expect("it runs");
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_eq!((output.status.code(), service.requests().len()), (Some(3), 0), "{errors}");
    assert!(errors.contains("--allow-http"), "{errors}");
    let ended = service.test(&[]);
    assert_eq!(ended.status, 0, "{ended:?}");
    assert!(ended.stderr.contains("WARNING: plain HTTP"), "{}", ended.stderr);
}

#[test]
fn http_over_a_network_is_a_fault_and_needs_an_option() {
    let service = Service::start(usual());
    let url = format!("http://0.0.0.0:{}", service.address.port());
    // `run` gives --allow-http, which is for a loopback address only.
    let ended = common::run(&["--url", &url]);
    assert_eq!((ended.status, service.requests().len()), (3, 0), "{ended:?}");
    let ended = common::run(&["--url", &url, "--insecure-plain-http-on-network"]);
    assert_eq!((ended.status, ended.checks("fail")), (1, vec!["transport"]), "{ended:?}");
}
