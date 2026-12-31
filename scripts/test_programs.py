# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Tests of programs.py."""

import datetime
import pathlib
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import programs  # noqa: E402

TREE = """\
0|scitt-client v0.1.0 (/src/crates/scitt-client)|MIT OR Apache-2.0|https://example.com/
1|scitt v0.1.0 (/src/crates/scitt)|MIT OR Apache-2.0|https://example.com/
2|aws-lc-rs v1.2.3|ISC|https://example.com/
1|ureq v3.0.0|MIT/Apache-2.0|
2|aws-lc-rs v1.2.3 (*)|ISC|https://example.com/
"""
TIME = datetime.datetime(2027, 1, 31, tzinfo=datetime.timezone.utc)


class Programs(unittest.TestCase):
    def test_sbom_has_each_crate_once_and_what_it_needs(self):
        packages, needs = programs.parse_tree(TREE)
        bill = programs.sbom(packages, needs, {("ureq", "3.0.0"): "aa"}, "some-target", TIME)
        self.assertEqual(bill["metadata"]["component"]["purl"], "pkg:cargo/scitt-client@0.1.0")
        self.assertEqual([c["name"] for c in bill["components"]], ["aws-lc-rs", "scitt", "ureq"])
        ureq = bill["components"][2]
        self.assertEqual(ureq["licenses"], [{"expression": "MIT OR Apache-2.0"}])
        self.assertEqual(ureq["hashes"], [{"alg": "SHA-256", "content": "aa"}])
        self.assertEqual(
            {d["ref"]: d["dependsOn"] for d in bill["dependencies"]},
            {
                "pkg:cargo/scitt-client@0.1.0": ["pkg:cargo/scitt@0.1.0", "pkg:cargo/ureq@3.0.0"],
                "pkg:cargo/scitt@0.1.0": ["pkg:cargo/aws-lc-rs@1.2.3"],
                "pkg:cargo/ureq@3.0.0": ["pkg:cargo/aws-lc-rs@1.2.3"],
                "pkg:cargo/aws-lc-rs@1.2.3": [],
            },
        )

    def test_licenses_have_each_text_once_and_none_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for name, file, text in [("a", "LICENSE-MIT", "one"), ("b", "COPYING", "one\n"), ("c", "README", "x")]:
                (root / name).mkdir()
                (root / name / file).write_text(text)
            where = {(name, "1.0.0"): root / name for name in "abc"}
            text = programs.licenses([("a", "1.0.0"), ("b", "1.0.0")], where)
            self.assertEqual(text.count("one"), 1)
            self.assertIn("a 1.0.0, b 1.0.0", text)
            with self.assertRaises(programs.Refused):
                programs.licenses([("c", "1.0.0")], where)

    def test_the_same_files_give_the_same_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            one, two = pathlib.Path(directory, "one.tar.gz"), pathlib.Path(directory, "two.tar.gz")
            programs.write_archive(one, {"d/b": (0o644, b"text"), "d/a": (0o755, b"program")}, TIME)
            programs.write_archive(two, {"d/a": (0o755, b"program"), "d/b": (0o644, b"text")}, TIME)
            self.assertEqual(one.read_bytes(), two.read_bytes())
            with tarfile.open(one) as archive:
                self.assertEqual([(m.name, m.mode) for m in archive], [("d/a", 0o755), ("d/b", 0o644)])

    def test_targets(self):
        self.assertEqual(programs.target_of("Linux", "x86_64"), "x86_64-unknown-linux-musl")
        self.assertEqual(programs.target_of("Darwin", "arm64"), "aarch64-apple-darwin")
        self.assertEqual(programs.target_of("Darwin", "x86_64"), "x86_64-apple-darwin")
        for system, machine in [("Darwin", "ppc"), ("Linux", "riscv64"), ("Windows", "x86_64")]:
            with self.subTest(system=system, machine=machine), self.assertRaises(programs.Refused):
                programs.target_of(system, machine)


if __name__ == "__main__":
    unittest.main()
