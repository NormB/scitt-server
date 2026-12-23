// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! A web server for files, which can also answer badly.

use std::collections::VecDeque;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// It serves a directory until the end of the process.
pub struct Web {
    pub address: SocketAddr,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    asked: Vec<String>,
    /// Whole answers that come before files.
    instead: VecDeque<Vec<u8>>,
}

impl Web {
    pub fn new(directory: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let state = Arc::new(Mutex::new(State::default()));
        let (shared, directory) = (Arc::clone(&state), directory.to_owned());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (state, directory) = (Arc::clone(&shared), directory.clone());
                std::thread::spawn(move || answer(&stream, &state, &directory));
            }
        });
        Self { address, state }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    /// Answers the next requests with these bytes.
    pub fn instead(&self, answers: &[&str]) {
        let answers = answers.iter().map(|answer| answer.as_bytes().to_vec());
        self.state.lock().expect("the state").instead.extend(answers);
    }

    /// The paths that were asked for since the last call, in order of the alphabet.
    pub fn asked(&self) -> Vec<String> {
        let mut asked = std::mem::take(&mut self.state.lock().expect("the state").asked);
        asked.sort();
        asked
    }
}

fn answer(mut stream: &TcpStream, state: &Mutex<State>, directory: &Path) -> Option<()> {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).ok()?;
    let mut line = String::new();
    while reader.read_line(&mut line).ok()? > 2 {
        line.clear();
    }
    let path = first.split(' ').nth(1)?.trim_start_matches('/').to_owned();
    let instead = {
        let mut state = state.lock().ok()?;
        state.asked.push(path.clone());
        state.instead.pop_front()
    };
    if let Some(instead) = instead {
        return stream.write_all(&instead).ok();
    }
    let (status, body) = match std::fs::read(directory.join(&path)) {
        Ok(body) => ("200 OK", body),
        Err(_) => ("404 Not Found", Vec::new()),
    };
    let len = body.len();
    write!(stream, "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n")
        .ok()?;
    stream.write_all(&body).ok()
}
