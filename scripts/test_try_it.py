# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Tests of try_it.py: how it reads a page, and that it finds what is wrong."""

import contextlib
import io
import os
import pathlib
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import try_it  # noqa: E402

HELP = """Runs it.

Options:
      --data <DATA>
          The directory. See --listen
      --listen <LISTEN>
          The address [default: 127.0.0.1:8080]
  -h, --help
          Print help
"""
PAGE = """## tool serve

| Option | Default | Meaning |
|---|---|---|
| `--data` | Required | The directory |
| `--listen` | `127.0.0.1:8080` | The address |

## Next
"""


class Pages(unittest.TestCase):
    def test_every_page_with_commands_is_run(self):
        run = {try_it.INSTALL, *try_it.UNTESTED, *(name for guide in try_it.GUIDES + try_it.SYSTEM for name in guide)}
        with_commands = {p.stem for p in try_it.DOCS.glob("*.md") if "\n```sh\n" in p.read_text(encoding="utf-8")}
        # Pages that website.py made are not guides. The measurements of one take hours.
        self.assertEqual(with_commands - {"changelog", "capacity"}, run)
        try_it.page_steps(run)  # no marker is wrong
        for name in try_it.UNTESTED:
            self.assertTrue(all(step.skip for step in try_it.page_steps([name])), name)

    def test_markers_and_expected_text(self):
        text = (
            "```sh\na\n```\n\nIt prints:\n\n```text\none\n```\n\n```text\nnot this\n```\n\n"
            "<!-- docs-test: stop; exit 4 -->\n```sh\nb\n```\n\n## Next\n\n```text\nan example\n```\n\n"
            "<!-- docs-test: file /etc/x -->\n```ini\nc\n```\n\n```toml\nd\n```\n"
        )
        first, second, third = try_it.read_steps("page", text)
        self.assertEqual((first.code, first.expected, first.place), ("a", "one\n", "page.md:1"))
        self.assertEqual((second.stop, second.exit, second.expected), (True, 4, None))
        self.assertEqual((third.path, third.code), ("/etc/x", "c"))

    def test_a_step_with_sudo_needs_the_option(self):
        for system in [False, True]:
            with self.subTest(system=system):
                steps = try_it.page_steps(["getting-started"], system)
                self.assertEqual([step.skip for step in steps if "sudo " in step.code], [not system])

    def test_the_unit_leaves_port_443_of_other_addresses_alone(self):
        steps = try_it.page_steps(["systemd"], True)
        self.assertFalse([step.place for step in steps if "0.0.0.0:443" in step.code + (step.expected or "")])
        unit = next(step for step in steps if step.path == "/etc/systemd/system/scitt-server.service")
        self.assertIn("--listen 127.0.0.1:443 ", unit.code)

    def test_an_unknown_marker_is_refused(self):
        for marker in ["skip", "sometimes", "exit four"]:
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                try_it.read_steps("page", f"<!-- docs-test: {marker} -->\n```sh\na\n```\n")

    def test_what_a_page_says_a_step_prints(self):
        for expected, printed, same in [
            ("a\n", "a\n", True),
            ("a\n", "b\n", False),
            ("a\n", "a\nb\n", False),
            ("key: <a key>\n", "key: 12 34\n", True),
            ("key: <a key>\n", "key: \n", False),
            ("a\n…\nd\n", "a\nb\nc\nd\n", True),
            ("a\n…\n", "a\n", True),
            ("a.c\n", "abc\n", False),
        ]:
            with self.subTest(expected=expected, printed=printed):
                self.assertEqual(try_it.matches(expected, printed), same)


class Run(unittest.TestCase):
    def wrong(self, *steps):
        with contextlib.redirect_stdout(io.StringIO()):
            return try_it.run_all([try_it.Step("here", **step) for step in steps], dict(os.environ))

    def test_steps_share_a_directory(self):
        self.assertEqual(self.wrong({"code": "echo 1 > a"}, {"code": "cat a", "expected": "1\n"}), [])

    def test_other_output_and_other_status_are_found(self):
        self.assertEqual(len(self.wrong({"code": "echo 2", "expected": "1\n"})), 1)
        self.assertEqual(len(self.wrong({"code": "false; true"})), 1)
        self.assertEqual(len(self.wrong({"code": "true", "exit": 4})), 1)

    def test_output_that_the_page_leaves_out_is_found(self):
        self.assertEqual(len(self.wrong({"code": "echo 1"})), 1)
        self.assertEqual(self.wrong({"code": "echo 1", "expected": "…\n"}), [])

    def test_errors_are_compared_when_the_page_shows_them(self):
        fails = {"code": "echo out; echo why >&2; exit 3", "exit": 3, "stderr": True}
        self.assertEqual(self.wrong(fails | {"expected": "why\n"}), [])
        self.assertEqual(len(self.wrong(fails | {"expected": "out\n"})), 1)
        self.assertEqual(self.wrong(fails | {"stderr": False, "both": True, "expected": "out\nwhy\n"}), [])

    def test_background(self):
        serve = {"code": "echo warning; echo ready 1; sleep 60", "background": "ready"}
        self.assertEqual(self.wrong(serve | {"expected": "ready <n>\n…\n"}, {"code": "true", "stop": True}), [])
        self.assertEqual(len(self.wrong(serve | {"expected": "ready 2\n"})), 1)
        self.assertEqual(len(self.wrong({"code": "echo no", "background": "ready"})), 1)


class Options(unittest.TestCase):
    def test_the_example_of_a_help_text(self):
        helped = "Options:\n  --a  b\n\nExample:\n  tool a \\\n    --b c\n\nExit status: 0 done\n"
        guide = "```sh\ntool a \\\n  --b {}\n```\n"
        self.assertEqual(list(try_it.compare_example("tool a", helped, guide.format("c"))), [])
        self.assertEqual(len(list(try_it.compare_example("tool a", helped, guide.format("d")))), 1)
        self.assertEqual(list(try_it.compare_example("tool a", "Options:\n  --a  b\n", "")), [])

    def test_a_right_table(self):
        self.assertEqual(list(try_it.compare_options("tool serve", "\n" + PAGE, HELP)), [])

    def test_each_difference_is_found(self):
        for old, new, expected in [
            ("| `--data` | Required | The directory |\n", "", "leaves out --data"),
            ("`--data`", "`--dir`", "there is no --dir"),
            ("`127.0.0.1:8080`", "`127.0.0.1:80`", "the default is"),
        ]:
            with self.subTest(new=new):
                wrong = list(try_it.compare_options("tool serve", "\n" + PAGE.replace(old, new), HELP))
                self.assertTrue(any(expected in w for w in wrong), wrong)


if __name__ == "__main__":
    unittest.main()
