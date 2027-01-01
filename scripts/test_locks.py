# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Tests of check-locks.sh, with packages that need nothing from crates.io."""

import pathlib
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-locks.sh"


def manifest(name, version, more=""):
    return f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2024"\n[lib]\npath = "lib.rs"\n{more}[workspace]\n'


class Locks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        (self.root / "fuzz").mkdir()
        self.write("Cargo.toml", manifest("one", "0.1.0"))
        self.write("fuzz/Cargo.toml", manifest("two", "0.0.0", '[dependencies]\none = { path = ".." }\n'))
        for package in (".", "fuzz"):
            self.write(f"{package}/lib.rs", "")
            self.run_in("cargo", "generate-lockfile", "--offline", "--manifest-path", f"{package}/Cargo.toml")
        self.run_in("git", "init", "--quiet")
        self.run_in("git", "add", ".")

    def write(self, name, text):
        (self.root / name).write_text(text, encoding="utf-8")

    def run_in(self, *command, check=True):
        return subprocess.run(command, cwd=self.root, capture_output=True, text=True, check=check)

    def test_a_version_that_only_one_lock_file_has_is_found(self):
        self.assertEqual(self.run_in("bash", str(SCRIPT)).stdout, "check-locks: ok\n")
        self.write("Cargo.toml", manifest("one", "0.2.0"))
        self.run_in("cargo", "generate-lockfile", "--offline")
        before = (self.root / "fuzz/Cargo.lock").read_text(encoding="utf-8")
        done = self.run_in("bash", str(SCRIPT), check=False)
        self.assertEqual(done.returncode, 1)
        self.assertIn("check-locks: fuzz/Cargo.lock does not fit", done.stderr)
        self.assertNotIn("check-locks: Cargo.lock", done.stderr)
        self.assertEqual((self.root / "fuzz/Cargo.lock").read_text(encoding="utf-8"), before, "it only looks")


if __name__ == "__main__":
    unittest.main()
