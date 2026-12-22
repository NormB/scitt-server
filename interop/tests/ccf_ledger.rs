// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The library against a running scitt-ccf-ledger, which
//! `scripts/interop-ccf.sh` builds and starts: statements that the library
//! writes, its client with the rules of SCRAPI revision 09, and its check of
//! the receipts.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use scitt::client::{
    Action, Event, FetchedKeys, Now, Options, Outcome, Registration, Request, Response, ServiceUrl,
};
use scitt::key::Algorithm;
use scitt::receipt::TrustedLog;
use scitt::signer::SigningKey;
use scitt::statement::{Draft, HashAlgorithm, Statement};
use scitt::{Category, ccf};

/// Enough entries for paths of several lengths.
const STATEMENTS: u8 = 12;

/// An answer: the status, the headers and the body.
struct Answer(u16, Vec<(String, String)>, Vec<u8>);

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        let mut headers = self.1.iter();
        headers.find(|(found, _)| found.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
}

/// Sends a request with curl. The service answers as revision 09 says only if
/// the query names the date of its interface. Its certificate is not checked:
/// it runs on this machine.
fn send(request: &Request<'_>) -> Answer {
    let mut curl = Command::new("curl");
    curl.args(["--silent", "--show-error", "--insecure", "--include", "--max-time", "30"]);
    curl.args(["--request", request.method.as_str(), "--header", "Expect:"]);
    for (name, value) in request.headers {
        curl.args(["--header", &format!("{name}: {value}")]);
    }
    if !request.body.is_empty() {
        curl.args(["--data-binary", "@-"]);
    }
    curl.arg(format!("{}?api-version=2026-03-26", request.url));
    let mut running =
        curl.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("curl starts");
    let mut input = running.stdin.take().expect("its input");
    input.write_all(request.body).expect("the body is sent");
    drop(input);
    let output = running.wait_with_output().expect("curl ends");
    assert!(output.status.success(), "curl: {}: {}", output.status, request.url);
    let answer = output.stdout;
    let end = answer.windows(4).position(|four| four == b"\r\n\r\n").expect("a head");
    let head = std::str::from_utf8(&answer[..end]).expect("a head in ASCII");
    let mut lines = head.split("\r\n");
    let status = lines.next().and_then(|line| line.split(' ').nth(1)).expect("a status line");
    let headers = lines.filter_map(|line| line.split_once(':'));
    let headers = headers.map(|(name, value)| (name.to_owned(), value.trim().to_owned()));
    Answer(status.parse().expect("a status"), headers.collect(), answer[end + 4..].to_vec())
}

fn run(mut registration: Registration) -> Outcome {
    let start = SystemTime::now();
    let now = || Now {
        elapsed: start.elapsed().unwrap_or_default(),
        unix_time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
        random: 0x80,
    };
    let mut action = registration.handle(Event::Start, now());
    loop {
        action = match action {
            Action::Send(request) => {
                let answer = send(&request);
                let response = Response::new(answer.0, &answer.2)
                    .location(answer.header("location"))
                    .retry_after(answer.header("retry-after"))
                    .content_type(answer.header("content-type"));
                registration.handle(Event::Response(response), now())
            }
            Action::Wait(time) => {
                std::thread::sleep(time.min(Duration::from_secs(5)));
                registration.handle(Event::Timer, now())
            }
            Action::End(outcome) => return outcome,
        };
    }
}

fn variable(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name}: run scripts/interop-ccf.sh"))
}

#[test]
#[ignore = "needs a running service: scripts/interop-ccf.sh"]
fn statements_are_registered_and_their_receipts_verify() {
    let service = ServiceUrl::new(&variable("SCITT_CCF_URL")).expect("the URL of the service");
    let files = std::path::PathBuf::from(variable("SCITT_CCF_FILES"));
    let file = |name: &str| std::fs::read(files.join(name)).expect(name);
    let key = String::from_utf8(file("issuer.pem")).expect("a PEM text");
    let key = SigningKey::from_pkcs8_pem(&key).expect("the issuer's key");
    let chain = vec![file("issuer.der"), file("root.der")];
    let fingerprint = HashAlgorithm::Sha256.digest(&chain[1]);
    let issuer = format!(
        "did:x509:0:sha256:{}::subject:CN:scitt-interop",
        URL_SAFE_NO_PAD.encode(fingerprint)
    );

    let mut registered = Vec::new();
    for number in 0..STATEMENTS {
        let subject = format!("urn:example:{number}");
        let draft = Draft::hash_envelope(&issuer, &subject, HashAlgorithm::Sha256, &[number; 32])
            .expect("a statement")
            .certificates(chain.clone());
        let unsigned = draft.prepare(Algorithm::Es256).expect("a statement");
        let bytes = unsigned.sign(&key).expect("a signature");
        let mut options = Options::default();
        options.draft_09 = true;
        let run = run(Registration::new(&service, bytes.clone(), options).expect("a statement"));
        let Outcome::Registered { receipt, location } = run else { panic!("{run:?}") };
        assert!(location.is_some(), "the location is known");
        registered.push((bytes, receipt.as_bytes().to_vec()));
    }

    let keys = send(&service.keys_request());
    assert_eq!(keys.0, 200, "the keys of the service");
    let keys = FetchedKeys::read(&keys.2).expect("a key set");
    // The service was started for this test, on this machine.
    let log = TrustedLog::with_keys(keys.into_trusted());
    let mut roots = Vec::new();
    for (index, (bytes, receipt)) in registered.iter().enumerate() {
        let statement = Statement::read(bytes).expect("a statement");
        let statement = statement.verify(key.public_key()).expect("the issuer's signature");
        let receipt = ccf::Receipt::read(receipt).expect("a receipt");
        let verified = receipt.verify_statement(&statement, &log).expect("it verifies");
        assert!(verified.registered_at().is_some(), "{index}: the time");
        roots.push(*verified.root());
        let (other, _) = &registered[(index + 1) % registered.len()];
        let other = Statement::read(other).expect("a statement").cose().entry();
        let wrong = receipt.verify(&other, &log).err().map(|error| error.category());
        assert_eq!(wrong, Some(Category::Proof), "{index}: another statement");
    }
    roots.dedup();
    assert!(roots.len() > 1, "the tree has grown: {roots:?}");
}
