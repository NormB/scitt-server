// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! SRV-408, SRV-411: limits by address and by issuer, as clients see them. The times
//! are in the tests of the module `rates`.

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::witness::{TestLog, TestWitness, ask};
use common::{Directory, ISSUER, LOG, Log, Reply, Server, certificate, draft, program, send, sign};
use scitt::key::{Algorithm, KeyType};
use scitt::signer::SigningKey;
use scitt_server::ClientLimits;

const COSE: (&str, &str) = ("Content-Type", "application/cose");

fn start(log: &Log, options: &[&str]) -> Server {
    let mut command = program();
    command.args([
        "serve",
        "--plain-http",
        "--listen",
        "127.0.0.1:0",
        "--metrics",
        "127.0.0.1:0",
        "--data",
    ]);
    command.arg(log.path()).args(options);
    Server::run(command).expect("it starts")
}

/// The metrics as text.
fn metrics(server: &Server) -> String {
    let address = server.metrics.expect("an address");
    let reply = send(address, "GET", "/metrics", &[], b"").expect("the metrics");
    String::from_utf8(reply.body).expect("a text")
}

fn has_line(text: &str, line: &str) {
    assert!(text.lines().any(|found| found == line), "{line} in\n{text}");
}

/// The answer to a client over a limit. Returns the seconds it has to wait.
fn limited(reply: &Reply) -> u64 {
    assert_eq!(reply.status, 429, "{}", reply.head);
    assert_eq!(reply.word(), "rate");
    let title = b"Too Many Requests";
    assert!(reply.body.windows(title.len()).any(|part| part == title), "the title of SCRAPI");
    let wait = reply.header("retry-after").expect("Retry-After");
    wait.parse().expect("a number of seconds")
}

/// SRV-101 too: the length is checked before the rate, and all else after it.
#[test]
fn an_address_over_its_limit_is_refused_and_no_other() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = start(&log, &["--trusted-proxy", "127.0.0.1", "--requests-per-minute", "4"]);
    let ask = |client: &str, method: &str, path: &str, kind: &str, body: &[u8]| {
        let headers = [("X-Forwarded-For", client), ("Content-Type", kind)];
        server.send(method, path, &headers, body)
    };
    let good = log.statement("urn:example:1");
    let too_long = vec![0; 65_537];
    // Each request counts, whatever becomes of it.
    assert_eq!(ask("192.0.2.1", "GET", "/", "", b"").status, 200);
    assert_eq!(ask("192.0.2.1", "GET", "/nothing", "", b"").status, 404);
    assert_eq!(ask("192.0.2.1", "DELETE", "/keys", "", b"").status, 405);
    assert_eq!(ask("192.0.2.1", "POST", "/entries", COSE.1, &too_long).status, 413);

    for (method, path, kind, body) in [
        ("GET", "/", "", &b""[..]),
        ("GET", "/nothing", "", b""),
        ("DELETE", "/keys", "", b""),
        ("GET", "/keys", "", &too_long),
        ("POST", "/entries", "text/plain", b"nothing"),
        ("POST", "/entries", COSE.1, &good),
    ] {
        let wait = limited(&ask("192.0.2.1", method, path, kind, body));
        assert!((1..=15).contains(&wait), "{method} {path}: a quarter of a minute, not {wait}");
    }
    // What the client itself writes before its address does not help it.
    limited(&ask("198.51.100.7, 192.0.2.1", "GET", "/", "", b""));
    let refused = ask("192.0.2.1", "POST", "/entries", "text/plain", &too_long);
    assert_eq!((refused.status, refused.word().as_str()), (413, "length"), "before the rate");

    let other = ask("192.0.2.2", "POST", "/entries", COSE.1, &good);
    assert_eq!(other.status, 201, "another client, with the statement of the first");
    let text = metrics(&server);
    has_line(&text, "scitt_rate_limited_total{by=\"address\"} 7");
    has_line(&text, "scitt_rate_limited_total{by=\"issuer\"} 0");
    has_line(&text, "scitt_rate_forgotten_addresses_total 0");
    has_line(&text, "scitt_refusals_total{reason=\"rate\"} 7");
    has_line(&text, "scitt_entries 3");
    for address in ["192.0.2", "198.51.100", "127.0.0.1"] {
        assert!(!text.contains(address), "{address} in\n{text}");
    }
}

#[test]
fn who_waits_as_long_as_told_is_answered() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = start(&log, &["--trusted-proxy", "127.0.0.1", "--requests-per-minute", "30"]);
    let ask = || server.send("GET", "/", &[("X-Forwarded-For", "192.0.2.1")], b"");
    let refused = (0..100).map(|_| ask()).find(|reply| reply.status != 200);
    let wait = limited(&refused.expect("a limit"));
    std::thread::sleep(Duration::from_secs(wait));
    assert_eq!(ask().status, 200, "after {wait} seconds");
}

/// Behind a proxy that nobody named, all clients have the address of the proxy.
/// One of them must not use up what is there for all.
#[test]
fn a_program_on_this_machine_is_not_limited_by_its_address() {
    let log = Log::new(Algorithm::MlDsa65);
    let place = Directory::new();
    let start = |options: &[&str]| {
        let errors = place.path().join("errors");
        let mut command = program();
        command.args([
            "serve",
            "--plain-http",
            "--listen",
            "127.0.0.1:0",
            "--requests-per-minute",
            "1",
            "--data",
        ]);
        command.arg(log.path()).args(options);
        let file = std::fs::File::create(&errors).expect("a file");
        let server = Server::run_with(command, file.into()).expect("it starts");
        (server, std::fs::read_to_string(&errors).expect("the output"))
    };
    let (server, errors) = start(&[]);
    assert!(errors.contains("--trusted-proxy"), "the start says so: {errors}");
    for _ in 0..5 {
        let headers = [("X-Forwarded-For", "192.0.2.1")];
        assert_eq!(server.send("GET", "/", &headers, b"").status, 200);
    }
    drop(server);
    let (server, errors) = start(&["--trusted-proxy", "127.0.0.1"]);
    assert!(!errors.contains("--trusted-proxy"), "{errors}");
    assert_eq!(server.get("/").status, 200);
    limited(&server.get("/"));
}

/// Statements are public, and so are the names of issuers. Neither a forged
/// statement nor an old one takes anything from the issuer.
#[test]
fn only_new_statements_of_an_issuer_count_for_it() {
    let other = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let name = "https://other.example";
    let log = Log::with(|setup| setup.issuer(name, other.public_key().clone()));
    let server = start(&log, &["--entries-per-minute", "3"]);

    let mut forged = log.statement("urn:example:forged");
    *forged.last_mut().expect("a byte") ^= 1;
    for _ in 0..5 {
        assert_eq!(server.post(&forged).word(), "signature");
    }
    let first = log.statement("urn:example:0");
    std::thread::scope(|scope| {
        for _ in 0..10 {
            scope.spawn(|| assert_eq!(server.post(&first).status, 201));
        }
    });
    for number in 1..3 {
        let reply = server.post(&log.statement(&format!("urn:example:{number}")));
        assert_eq!(reply.status, 201, "the first counted once: {}", reply.head);
    }
    let new = log.statement("urn:example:3");
    let wait = limited(&server.post(&new));
    assert!((1..=20).contains(&wait), "a third of a minute, not {wait}");
    // An answer that was lost can be had again, and at the same address.
    let again = server.post(&first);
    assert_eq!(again.status, 201, "{}", again.head);
    let location = again.header("location").and_then(|location| location.strip_prefix(LOG));
    assert_eq!(server.get(location.expect("a location in the log")).status, 200);
    // The signature is checked before.
    assert_eq!(server.post(&forged).word(), "signature");

    let statement = sign(&other, draft(name, "urn:example:4").key(other.public_key()));
    assert_eq!(server.post(&statement).status, 201, "another issuer");
    let text = metrics(&server);
    has_line(&text, "scitt_rate_limited_total{by=\"address\"} 0");
    has_line(&text, "scitt_rate_limited_total{by=\"issuer\"} 1");
    has_line(&text, "scitt_entries 6");
    assert!(!text.contains(ISSUER) && !text.contains(name), "{text}");
}

#[test]
fn a_wrong_limit_stops_the_start() {
    let log = Log::new(Algorithm::MlDsa65);
    for (options, code) in [
        (&["--requests-per-minute", "0"][..], 2),
        (&["--entries-per-minute", "0"], 2),
        (&["--connections-per-address", "0"], 2),
        (&["--requests-per-minute", "1.5"], 2),
        (&["--requests-per-minute", "4294967296"], 2),
        (&["--entries-per-minute", "None"], 2),
        (&["--entries-per-minute", "https://issuer.example="], 2),
        (&["--requests-per-minute", "192.0.2.0/33=5"], 1),
        (&["--requests-per-minute", "192.0.2.0/=5"], 1),
        (&["--requests-per-minute", "2001:db8::/65=5"], 1),
        (&["--requests-per-minute", "nobody=5"], 1),
        (&["--requests-per-minute", "5", "--requests-per-minute", "6"], 1),
        // The same network, written in two ways.
        (
            &[
                "--requests-per-minute",
                "192.0.2.0/24=5",
                "--requests-per-minute",
                "192.0.2.77/24=none",
            ],
            1,
        ),
        (&["--requests-per-minute", "192.0.2.1=5", "--requests-per-minute", "192.0.2.1/32=9"], 1),
        (
            &[
                "--requests-per-minute",
                "192.0.2.1=5",
                "--requests-per-minute",
                "::ffff:192.0.2.1=9",
            ],
            1,
        ),
        (&["--trusted-proxy", "192.0.2.0/33"], 2),
        (&["--trusted-proxy", "proxy.example"], 2),
        (&["--entries-per-minute", "urn:a=5", "--entries-per-minute", "urn:a=none"], 1),
    ] {
        let mut command = program();
        command
            .args(["serve", "--plain-http", "--listen", "127.0.0.1:0", "--data"])
            .arg(log.path());
        let output = command.args(options).output().expect("it ends");
        let errors = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(code), "{options:?}: {errors}");
        assert!(errors.contains(options[0]), "{options:?}: {errors}");
    }
}

/// What the start prints before it listens.
fn start_lines(log: &Log, options: &[&str]) -> (Vec<String>, String) {
    let mut command = program();
    command.args(["serve", "--data"]).arg(log.path()).args(options);
    if !options.contains(&"--listen") {
        command.args(["--plain-http", "--listen", "127.0.0.1:0"]);
    }
    let command = command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("it starts");
    let output = BufReader::new(child.stdout.take().expect("the output"));
    let lines = output.lines().map(|line| line.expect("a line"));
    let lines = lines.take_while(|line| !line.starts_with("listening on ")).collect();
    child.kill().expect("a kill");
    let output = child.wait_with_output().expect("an end");
    (lines, String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn the_start_and_the_metrics_say_which_limits_hold() {
    let log = Log::new(Algorithm::MlDsa65);
    let (lines, errors) = start_lines(&log, &[]);
    for line in [
        "limit:       12000 requests a minute from one address",
        "limit:       6000 new entries a minute of one issuer",
        "limit:       1024 connections of one address at a time",
    ] {
        assert!(lines.iter().any(|found| found == line), "{line} in {lines:?}");
    }
    assert!(errors.contains("CLIENT LIMITS"), "{errors}");
    let help = program().args(["serve", "--help"]).output().expect("the help");
    let help = String::from_utf8(help.stdout).expect("a text");
    for number in [ClientLimits::REQUESTS_PER_MINUTE, ClientLimits::ENTRIES_PER_MINUTE] {
        assert!(help.contains(&format!("[default: {number}]")), "{number} in {help}");
    }
    let text = metrics(&start(&log, &[]));
    has_line(&text, "scitt_rate_limit_per_minute{by=\"address\"} 12000");
    has_line(&text, "scitt_rate_limit_per_minute{by=\"issuer\"} 6000");
    has_line(&text, "scitt_connections_per_address 1024");

    // A choice of the operator, and not a mistake: no warning.
    let none = [
        ["--requests-per-minute", "none"],
        ["--entries-per-minute", "none"],
        ["--connections-per-address", "none"],
        ["--entries-per-minute", "https://issuer.example=70000"],
    ];
    let none = none.as_flattened();
    let (lines, errors) = start_lines(&log, none);
    for line in [
        "limit:       none requests a minute from one address",
        "limit:       none new entries a minute of one issuer",
        "limit:       none connections of one address at a time",
        "limit:       70000 new entries a minute of https://issuer.example",
    ] {
        assert!(lines.iter().any(|found| found == line), "{line} in {lines:?}");
    }
    assert!(!errors.to_lowercase().contains("limit"), "{errors}");
    let text = metrics(&start(&log, none));
    has_line(&text, "scitt_rate_limit_per_minute{by=\"address\"} +Inf");
    has_line(&text, "scitt_rate_limit_per_minute{by=\"issuer\"} +Inf");
    has_line(&text, "scitt_rate_limit_exceptions{by=\"address\"} 0");
    has_line(&text, "scitt_rate_limit_exceptions{by=\"issuer\"} 1");
    has_line(&text, "scitt_connections_per_address +Inf");
    assert!(!text.contains(ISSUER), "{text}");

    let (_, errors) = start_lines(&log, &["--entries-per-minute", "urn:nobody=5"]);
    assert!(errors.contains("no issuer urn:nobody"), "a slip in the name is seen: {errors}");
    let own = ["--requests-per-minute", "127.0.0.9/8=5"];
    let (lines, errors) = start_lines(&log, &own);
    let line = "limit:       5 requests a minute from each address of 127.0.0.0/8";
    assert!(lines.iter().any(|found| found == line), "without what does not count: {lines:?}");
    assert!(errors.contains("NO EFFECT: --requests-per-minute 127.0.0.0/8"), "{errors}");
    let (_, errors) = start_lines(&log, &[&own[..], &["--trusted-proxy", "127.0.0.1"]].concat());
    assert!(!errors.contains("NO EFFECT"), "for requests of the proxy itself: {errors}");
    // A proxy can also speak TLS with the service.
    let files = Directory::new();
    certificate(files.path());
    let (cert, key) = (files.path().join("cert.pem"), files.path().join("key.pem"));
    let tls = ["--tls-cert", cert.to_str().expect("a path"), "--tls-key"];
    let tls = [&tls[..], &[key.to_str().expect("a path"), "--listen", "0.0.0.0:0"]].concat();
    let (_, errors) = start_lines(&log, &tls);
    assert!(errors.contains("CLIENT LIMITS"), "{errors}");
}

#[test]
fn an_issuer_and_a_network_can_have_numbers_of_their_own() {
    // A name with the sign that stands before the number.
    let name = "https://ci.example/?a=b";
    let fast = SigningKey::generate(KeyType::MlDsa65).expect("a key");
    let log = Log::with(|setup| setup.issuer(name, fast.public_key().clone()));
    let own = format!("{name}=none");
    let mut options = vec!["--trusted-proxy", "127.0.0.1", "--entries-per-minute", "1"];
    options.extend(["--entries-per-minute", &own, "--requests-per-minute", "2"]);
    options.extend(["--requests-per-minute", "192.0.2.0/24=none"]);
    let server = start(&log, &options);
    let post = |statement: &[u8]| {
        server.send("POST", "/entries", &[COSE, ("X-Forwarded-For", "192.0.2.9")], statement)
    };
    assert_eq!(post(&log.statement("urn:example:0")).status, 201);
    limited(&post(&log.statement("urn:example:1")));
    for number in 0..5 {
        let statement = draft(name, &format!("urn:fast:{number}")).key(fast.public_key());
        assert_eq!(post(&sign(&fast, statement)).status, 201);
    }
    let ask = |client: &str| server.send("GET", "/", &[("X-Forwarded-For", client)], b"").status;
    let answers = ["198.51.100.1"; 3].map(ask);
    assert_eq!(answers, [200, 200, 429], "not in the network");
}

/// An address of this machine that is not a loopback one, if it has a network. CI
/// has to have one. No packet is sent for this.
fn own_address() -> Option<IpAddr> {
    let find = || {
        let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect("192.0.2.1:9").ok()?;
        Some(socket.local_addr().ok()?.ip())
    };
    let own = find().filter(|address| !address.is_loopback() && !address.is_unspecified());
    if own.is_none() {
        assert!(std::env::var_os("CI").is_none(), "this test needs a network");
        eprintln!("this machine has no network: only the tests of the module count connections");
    }
    own
}

/// `command` on `own`, with 3 connections for each address.
fn start_on(own: IpAddr, mut command: Command) -> Server {
    let listen = SocketAddr::new(own, 0).to_string();
    command.args(["--insecure-plain-http-on-network", "--metrics", "127.0.0.1:0"]);
    command.args(["--connections-per-address", "3", "--listen", &listen]);
    Server::run(command).expect("it starts")
}

/// The first bytes of the answer to a request, `None` if the connection is closed
/// without one.
fn first_answer(stream: &mut TcpStream) -> Option<String> {
    stream.set_read_timeout(Some(Duration::from_secs(20))).expect("a timeout");
    // It can be closed before the request is there.
    let _ = stream.write_all(b"GET /nothing HTTP/1.1\r\nHost: log.example\r\n\r\n");
    let mut start = [0; 12];
    stream.read_exact(&mut start).is_ok().then(|| String::from_utf8_lossy(&start).into_owned())
}

/// Holds all connections that one address can have.
fn hold_three(server: &Server) {
    has_line(&metrics(server), "scitt_connections_per_address 3");
    let connect = || TcpStream::connect(server.address).expect("a connection");
    let mut open: Vec<TcpStream> = (0..3).map(|_| connect()).collect();
    for stream in &mut open {
        assert_eq!(first_answer(stream).as_deref(), Some("HTTP/1.1 404"));
    }
    assert_eq!(first_answer(&mut connect()), None, "a fourth is closed without an answer");
    has_line(&metrics(server), "scitt_connections_refused_total 1");
    // The others are not disturbed, and the place of one that went away is free.
    drop(open.pop());
    let start = Instant::now();
    while first_answer(&mut connect()).is_none() {
        assert!(start.elapsed() < Duration::from_secs(10), "the place does not get free");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One client that is not on this machine, without a proxy.
#[test]
fn one_address_cannot_hold_all_connections() {
    let Some(own) = own_address() else { return };
    let log = Log::new(Algorithm::MlDsa65);
    let mut command = program();
    command.args(["serve", "--requests-per-minute", "20", "--data"]).arg(log.path());
    let server = start_on(own, command);
    hold_three(&server);
    let reply = (0..30).map(|_| send(server.address, "GET", "/", &[], b""));
    let reply = reply.filter_map(Result::ok).find(|reply| reply.status == 429);
    limited(&reply.expect("the limit of requests holds for it, too"));
}

/// The same for a witness, which has no limit of requests (WIT-109).
#[test]
fn one_address_cannot_hold_all_connections_of_a_witness() {
    let Some(own) = own_address() else { return };
    let log = TestLog::new("log.example/tlog/1", 4);
    let witness = TestWitness::knowing(&[&log]);
    let mut command = program();
    command.args(["witness", "serve", "--data"]).arg(witness.data());
    command.arg("--logs").arg(witness.beside("logs"));
    let server = start_on(own, command);
    hold_three(&server);
    // The place of a connection that has ended can get free a little later.
    let answer = |request: &str| {
        let start = Instant::now();
        loop {
            if let Ok(reply) = ask(server.address, request) {
                return reply.status;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "the log has no answer");
        }
    };
    assert_eq!(answer(&log.request(0, 4)), 200);
    for _ in 0..30 {
        assert_eq!(answer(&log.request(4, 4)), 200);
    }
    assert!(!metrics(&server).contains("scitt_rate_limit"), "no rates");
}

#[test]
fn a_witness_says_which_limit_holds() {
    let witness = TestWitness::knowing(&[&TestLog::new("log.example/tlog/1", 1)]);
    for (options, line, warns) in [
        (&[][..], "scitt_connections_per_address 1024", true),
        (&["--trusted-proxy", "127.0.0.1"], "scitt_connections_per_address 1024", false),
        (&["--connections-per-address", "none"], "scitt_connections_per_address +Inf", false),
    ] {
        let mut command = witness.command();
        command.args(options);
        let server = witness.start_with(command);
        has_line(&metrics(&server), line);
        has_line(&metrics(&server), "scitt_connections_refused_total 0");
        let errors = witness.errors();
        assert_eq!(errors.contains("CLIENT LIMITS"), warns, "{options:?}: {errors}");
    }
    let mut command = witness.command();
    let output = command.args(["--connections-per-address", "0"]).output().expect("it ends");
    assert_eq!(output.status.code(), Some(2), "0 is no limit");
}

/// SRV-411: a connection on which nothing is asked is closed, whether it was used
/// before or not.
#[test]
fn an_idle_connection_is_closed() {
    let log = Log::new(Algorithm::MlDsa65);
    let server = log.start();
    let idle = |request: &[u8]| {
        let mut stream = TcpStream::connect(server.address).expect("a connection");
        stream.set_read_timeout(Some(Duration::from_secs(25))).expect("a timeout");
        stream.write_all(request).expect("a request");
        let start = Instant::now();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).expect("it is closed");
        (answer, start.elapsed())
    };
    std::thread::scope(|scope| {
        let new = scope.spawn(|| idle(b""));
        let used = scope.spawn(|| idle(b"GET / HTTP/1.1\r\nHost: log.example\r\n\r\n"));
        let (_, time) = new.join().expect("an end");
        assert!((9..15).contains(&time.as_secs()), "a new one after {time:?}");
        let (answer, time) = used.join().expect("an end");
        assert!(answer.starts_with(b"HTTP/1.1 200 "), "an answer first");
        assert!((9..15).contains(&time.as_secs()), "a used one after {time:?}");
    });
}
