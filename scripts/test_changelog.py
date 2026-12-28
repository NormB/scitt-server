# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Tests of check_changelog.py."""

import pathlib
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_changelog  # noqa: E402

OLD = f"\n## [{check_changelog.OLD_FORM}] - 2026-12-23\n\nOlder text.\n\n### Added\n\n- A line.\n"
GOOD = """### Added

- **`scitt`: a thing that is
  new.**
  - Effect: You can use it,
    on two lines.
  - Docs: [a page](https://example.com/a/very/long/address)
"""


class Changelog(unittest.TestCase):
    def problems(self, section):
        return list(check_changelog.problems(f"# Changelog\n\n## [Unreleased]\n\n{section}{OLD}"))

    def test_good_sections(self):
        for section in [GOOD, "Nothing yet.\n", "", GOOD.replace("Effect", "Was"), f"{check_changelog.NOTICE}\n\n{GOOD}"]:
            with self.subTest(section=section):
                self.assertEqual(self.problems(section), [])

    def test_each_problem_is_found(self):
        for old, new, expected in [
            ("### Added", "### New", "is not one of"),
            ("### Added", "Text.\n\n### Added", "is not part of an entry"),
            ("### Added", "", "is not part of an entry"),
            ("### Added", f"### Added\n\n{check_changelog.NOTICE}", "is not part of an entry"),
            ("**`scitt`", "`scitt`", "bold sentence"),
            ("new.**", "new.** More.", "bold sentence"),
            ("new.**", "word " * 15 + "**", "at most 15"),
            ("on two lines", "word " * 25, "at most 25"),
            ("Effect:", "Result:", "does not start with one of"),
            ("Effect:", "Do:", "neither Effect: nor Was:"),
            ("Docs:", "Effect:", "is there twice"),
            ("  - Docs:", "    - Docs:", "is not part of an entry"),
        ]:
            with self.subTest(new=new):
                problems = self.problems(GOOD.replace(old, new, 1))
                self.assertTrue(any(expected in p for p in problems), problems)

    def test_the_last_entry_is_judged_too(self):
        self.assertEqual(len(self.problems("### Fixed\n\n- **`scitt`: a thing.**\n")), 1)

    def test_a_changelog_without_the_older_section_is_refused(self):
        with self.assertRaises(ValueError):
            check_changelog.judged("## [Unreleased]\n")


if __name__ == "__main__":
    unittest.main()
