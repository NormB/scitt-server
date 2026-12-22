// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A service that answers anything: a run ends, and sends only to the
//! service's host.
#![no_main]

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use scitt::client::{Action, Event, FetchedKeys, Now, Options, Registration, Response, ServiceUrl};
use scitt::key::Algorithm;

type Answer<'a> = (u16, Option<&'a str>, Option<&'a str>, Option<&'a str>, &'a [u8]);

fuzz_target!(|input: (&str, bool, Vec<Answer<'_>>)| {
    let (first, with_algorithm, answers) = input;
    let service = ServiceUrl::new("https://log.example/a").expect("a URL");
    let _ = ServiceUrl::new(first);
    let location = if first.is_empty() { "/a/entries/1" } else { first };
    let options = Options::default();
    let run = if with_algorithm {
        Registration::resume_with_algorithm(&service, location, Algorithm::Es256, options)
    } else {
        Registration::resume(&service, location, options)
    };
    let Ok(mut run) = run else {
        return;
    };
    let mut elapsed = Duration::ZERO;
    let now = |elapsed| Now { elapsed, unix_time: elapsed, random: 0x80 };
    let mut action = run.handle(Event::Start, now(elapsed));
    let mut answers = answers.into_iter();
    loop {
        action = match action {
            Action::Send(request) => {
                let url = request.url.to_ascii_lowercase();
                let rest = url.strip_prefix("https://log.example").expect("the host");
                let rest = rest.strip_prefix(":443").unwrap_or(rest);
                assert!(rest.is_empty() || rest.starts_with(['/', '?']), "the host ends: {url}");
                match answers.next() {
                    None => run.handle(Event::Error, now(elapsed)),
                    Some((status, location, retry_after, content_type, body)) => {
                        let _ = FetchedKeys::read(body);
                        let response = Response::new(status, body)
                            .location(location)
                            .retry_after(retry_after)
                            .content_type(content_type);
                        run.handle(Event::Response(response), now(elapsed))
                    }
                }
            }
            Action::Wait(time) => {
                elapsed += time;
                run.handle(Event::Timer, now(elapsed))
            }
            Action::End(_) => break,
        };
    }
});
