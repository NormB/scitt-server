// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The directories whose files a tool can read.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, Stat, fstat, openat};

use super::ToolError;
use crate::report::{Exit, Failure};

struct Place {
    /// As the user named it, and as the system calls it.
    names: [PathBuf; 2],
    directory: OwnedFd,
}

/// The directories that the start names.
pub(super) struct Places(Vec<Place>);

impl Places {
    pub(super) fn open(directories: &[PathBuf]) -> Result<Self, Failure> {
        let open = |path: &PathBuf| {
            let real = path.canonicalize()?;
            if !real.is_dir() {
                return Err(io::Error::other("it is not a directory"));
            }
            let directory = File::open(&real)?.into();
            Ok(Place { names: [path.clone(), real], directory })
        };
        let opened = directories.iter().map(|path| {
            open(path).map_err(|error| {
                Failure::new(Exit::File, "file", format!("--dir {}: {error}", path.display()))
            })
        });
        opened.collect::<Result<_, _>>().map(Self)
    }

    /// The directories as the system calls them.
    pub(super) fn names(&self) -> impl Iterator<Item = &Path> {
        self.0.iter().map(|place| place.names[1].as_path())
    }

    /// Opens a file below one of the directories. No step of the way can be a
    /// symbolic link: each is opened from the one before, so that nobody can put a
    /// link there between a check and the use.
    pub(super) fn file(&self, name: &str) -> Result<File, ToolError> {
        let refuse = |text: &str| Err(ToolError::new("path", text));
        let path = Path::new(name);
        let found = if path.is_absolute() {
            self.0.iter().find_map(|place| {
                let below = place.names.iter().find_map(|name| path.strip_prefix(name).ok())?;
                Some((place, below))
            })
        } else if let [only] = self.0.as_slice() {
            Some((only, path))
        } else if self.0.is_empty() {
            return refuse("This server was started without --dir, so it reads no files.");
        } else {
            return refuse("There are several directories, so the path has to be an absolute one.");
        };
        let Some((place, below)) = found else {
            return refuse("The file is not below a directory that this server was started with.");
        };
        let mut steps = Vec::new();
        for step in below.components() {
            match step {
                Component::Normal(step) => steps.push(step),
                Component::CurDir => {}
                _ => return refuse("The path must have no \"..\" in it."),
            }
        }
        let Some((last, directories)) = steps.split_last() else {
            return refuse("This is a directory and not a file.");
        };
        let usual = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut within = None;
        for step in directories {
            let from = within.as_ref().unwrap_or(&place.directory);
            within = Some(open_step(from, step, usual | OFlags::DIRECTORY)?);
        }
        let from = within.as_ref().unwrap_or(&place.directory);
        open_file(from, last)
    }
}

/// Opens a regular file. Anything else is not even opened, because that can do
/// something: a device can start, and whoever waits at a pipe goes on.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_file(from: &OwnedFd, name: &OsStr) -> Result<File, ToolError> {
    use std::os::fd::AsRawFd as _;

    // This one is only a name for what is there, also for a link.
    let found = open_step(from, name, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC)?;
    check_kind(fstat(&found))?;
    File::open(format!("/proc/self/fd/{}", found.as_raw_fd())).map_err(|error| not_opened(&error))
}

/// The same for a system that has no such name: what is there can become another
/// thing after the first look, and is then opened before it is refused.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_file(from: &OwnedFd, name: &OsStr) -> Result<File, ToolError> {
    check_kind(rustix::fs::statat(from, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW))?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = open_step(from, name, flags | OFlags::NONBLOCK | OFlags::NOCTTY)?;
    check_kind(fstat(&file))?;
    Ok(file.into())
}

fn check_kind(found: rustix::io::Result<Stat>) -> Result<(), ToolError> {
    let found = found.map_err(|error| not_opened(&error.into()))?;
    let kind = FileType::from_raw_mode(found.st_mode);
    let text = match kind {
        FileType::RegularFile => return Ok(()),
        FileType::Symlink => "This is a symbolic link, and none is followed.",
        _ => "This is not a regular file.",
    };
    Err(ToolError::new("path", text))
}

fn open_step(from: &OwnedFd, step: &OsStr, flags: OFlags) -> Result<OwnedFd, ToolError> {
    openat(from, step, flags, Mode::empty()).map_err(|error| not_opened(&error.into()))
}

fn not_opened(error: &io::Error) -> ToolError {
    let text = match error.kind() {
        io::ErrorKind::NotFound => "There is no such file.",
        io::ErrorKind::PermissionDenied => "This file cannot be read.",
        _ => "This file is not opened. A symbolic link never is, wherever it leads.",
    };
    ToolError::new("path", text).detail(error)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::fs::symlink;

    use super::*;

    /// MCP-112.
    #[test]
    fn a_file_is_below_a_directory_and_behind_no_link() {
        let root = tempfile::tempdir().expect("a directory");
        // On macOS the usual place is behind a link.
        let directory = root.path().canonicalize().expect("a path");
        let at = |name: &str| directory.join(name);
        std::fs::create_dir_all(at("in/sub")).expect("directories");
        std::fs::create_dir(at("in-too")).expect("a directory");
        for name in ["in/file", "in/sub/file", "out", "in-too/file"] {
            std::fs::write(at(name), name).expect("a file");
        }
        symlink(at("out"), at("in/link")).expect("a link");
        symlink(root.path(), at("in/up")).expect("a link");
        symlink("file", at("in/near")).expect("a link");
        symlink(at("in"), at("start")).expect("a link");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            at("in/pipe"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a pipe");

        // The start may name a link: the user chose that.
        let places = Places::open(&[at("start")]).expect("a directory");
        let read = |name: &str| {
            let mut text = String::new();
            places.file(name).ok()?.read_to_string(&mut text).ok()?;
            Some(text)
        };
        let absolute = |name: &str| at(name).display().to_string();
        assert_eq!(read("file").as_deref(), Some("in/file"));
        assert_eq!(read("./sub/file").as_deref(), Some("in/sub/file"));
        assert_eq!(read(&absolute("in/sub/file")).as_deref(), Some("in/sub/file"));
        assert_eq!(read(&absolute("start/file")).as_deref(), Some("in/file"));
        let refused = [
            "",
            ".",
            "sub",
            "none",
            "../out",
            "sub/../../out",
            "sub/../file",
            "link",
            "near",
            "up/out",
            "pipe",
            "file/x",
            "/etc/passwd",
            "a\0b",
        ];
        for name in refused {
            assert_eq!(read(name), None, "{name:?}");
        }
        for name in ["out", "in-too/file", "in/../out", "start/link"] {
            assert_eq!(read(&absolute(name)), None, "{name:?}");
        }

        // Whoever waits at the pipe for a reader goes on waiting.
        let (send, wrote) = std::sync::mpsc::channel();
        let pipe = at("in/pipe");
        let waits = std::thread::spawn(move || {
            let opened = std::fs::OpenOptions::new().write(true).open(pipe);
            send.send(opened.is_ok()).expect("somebody waits");
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(places.file("pipe").is_err());
        let is_open = wrote.recv_timeout(std::time::Duration::from_millis(200));
        assert!(is_open.is_err(), "the pipe was opened");
        drop(File::open(at("in/pipe")).expect("a reader"));
        waits.join().expect("an end");

        let two = Places::open(&[at("in"), at("in-too")]).expect("two");
        assert!(two.file("file").is_err(), "which one?");
        assert!(two.file(&absolute("in-too/file")).is_ok());
        assert!(Places::open(&[]).expect("none").file(&absolute("in/file")).is_err());
        assert!(Places::open(&[at("out")]).is_err());
    }
}
