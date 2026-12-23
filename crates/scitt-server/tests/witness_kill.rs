// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! WIT-105: a witness that is killed at any moment has every state for which an
//! answer has left, and starts again without help.
//!
//! As in kill.rs, a kill does not lose what the system has not written to the
//! disk yet, and `SCITT_SERVER_KILL_ROUNDS` sets the number of kills.

mod common;

use std::hash::{BuildHasher as _, RandomState};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::witness::{TestLog, TestWitness, ask, last};

/// Several, because all states are in one file.
const LOGS: usize = 4;

/// The most entries of a log. A test that reaches it goes on with the same size.
const SIZE: u64 = 1000;

/// A random number below `limit`.
fn random(limit: u64) -> u64 {
    RandomState::new().hash_one(0) % limit
}

/// What a log knows of the witness.
#[derive(Debug, Clone, Copy, Default)]
struct Known {
    /// Size and time of the last answer.
    size: u64,
    time: u64,
    /// The size of the last request, answered or not.
    asked: u64,
}

#[test]
fn no_state_is_behind_an_answer_when_the_process_is_killed() {
    let rounds: u64 = std::env::var("SCITT_SERVER_KILL_ROUNDS")
        .map_or(300, |rounds| rounds.parse().expect("a number of rounds"));
    for first in (0..rounds).step_by(50) {
        kill_again_and_again(50.min(rounds - first));
    }
}

fn kill_again_and_again(rounds: u64) {
    let logs: Vec<TestLog> =
        (0..LOGS).map(|number| TestLog::new(&format!("log.example/{number}"), SIZE)).collect();
    let witness = TestWitness::knowing(&logs.iter().collect::<Vec<_>>());
    let known: Vec<Mutex<Known>> = logs.iter().map(|_| Mutex::default()).collect();
    let answers = AtomicU64::new(0);
    for round in 0..rounds {
        if round % 4 == 0 {
            // Killed while it starts.
            let mut command = witness.command();
            command.stdout(Stdio::null()).stderr(Stdio::null());
            let mut child = command.spawn().expect("it starts");
            std::thread::sleep(Duration::from_micros(random(20_000)));
            child.kill().expect("a kill");
            child.wait().expect("an end");
        }
        let mut server = witness.start();
        let address = server.address;
        for (log, known) in logs.iter().zip(&known) {
            let mut known = known.lock().expect("what is known");
            let reply = last(address, log);
            if known.asked == 0 {
                continue;
            }
            if reply.status == 404 {
                assert_eq!(known.size, 0, "round {round}: a state is lost");
                continue;
            }
            let (size, time) = log.check_served(&reply.body, &witness.keys);
            assert!(size >= known.size, "round {round}: {size} is behind the answer {known:?}");
            assert!(size <= known.asked, "round {round}: nobody asked for {size}: {known:?}");
            assert!(time >= known.time, "round {round}: the time {time} is behind {known:?}");
            *known = Known { size, time, asked: size };
        }
        std::thread::scope(|scope| {
            for (log, known) in logs.iter().zip(&known) {
                let (witness, answers) = (&witness, &answers);
                scope.spawn(move || {
                    loop {
                        let mut known = known.lock().expect("what is known");
                        let (older, size) = (known.size, (known.size + 1).min(SIZE));
                        known.asked = size;
                        let request = log.request(older, size);
                        let Ok(reply) = ask(address, &request) else { return };
                        assert_eq!(reply.status, 200, "from {older} to {size}: {}", reply.head);
                        known.time = log.check_answer(size, &reply.body, &witness.keys);
                        known.size = size;
                        answers.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
            // Often right after an answer, else at any moment of the work on
            // the next ones.
            let count = || answers.load(Ordering::Relaxed);
            let (goal, start) = (count() + 1 + random(6), Instant::now());
            while count() < goal && start.elapsed() < Duration::from_secs(5) {
                std::hint::spin_loop();
            }
            if round % 2 == 0 {
                std::thread::sleep(Duration::from_micros(random(10_000)));
            }
            server.child.kill().expect("a kill");
        });
    }
    assert!(answers.into_inner() > rounds, "too few answers");
    let server = witness.start();
    for (log, known) in logs.iter().zip(&known) {
        let known = known.lock().expect("what is known");
        let (size, _) = log.check_served(&last(server.address, log).body, &witness.keys);
        assert!(size >= known.size, "{size} is behind the answer {known:?}");
        let reply = ask(server.address, &log.request(size, SIZE)).expect("an answer");
        assert_eq!(reply.status, 200, "it goes on");
    }
}
