# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Tests of website.py: how a document becomes a page, and that the check of
a built site finds each thing it is there to find."""

import datetime
import pathlib
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import website  # noqa: E402

TODAY = datetime.date(2027, 1, 1)


class Pages(unittest.TestCase):
    def test_links(self):
        for target, expected in [
            ("decisions.md", "@/decisions.md"),
            ("design.md#7-equivocation", "@/design.md#7-equivocation"),
            ("#sources", "#sources"),
            ("https://example.com/a.md", "https://example.com/a.md"),
            ("vectors/", website.REPO + "/tree/main/docs/vectors"),
            ("../SECURITY.md#what-counts", website.REPO + "/blob/main/SECURITY.md#what-counts"),
        ]:
            with self.subTest(target=target):
                self.assertEqual(website.page_link(target), expected)

    def test_page_drops_the_title_and_leaves_code_alone(self):
        text = "# Title\n\nSee [d](decisions.md) and [r][r].\n\n```text\n[d](decisions.md)\n```\n\n[r]: spec.md\n"
        body = website.page("design.md", text, 2).partition("\n+++\n")[2]
        self.assertEqual(body, "\nSee [d](@/decisions.md) and [r][r].\n\n```text\n[d](decisions.md)\n```\n\n[r]: @/spec.md\n")

    def write_pages(self, names):
        """The pages made from documents of these names, over old ones."""
        with tempfile.TemporaryDirectory() as directory:
            docs, content = pathlib.Path(directory, "docs"), pathlib.Path(directory, "content")
            docs.mkdir()
            content.mkdir()
            for name in names:
                (docs / name).write_text("# Title\n")
            for name in ("_index.md", "old.md"):
                (content / name).write_text("old")
            website.write_pages(docs, content)
            return {p.name for p in content.iterdir()}

    def test_one_page_for_each_document_and_none_left_over(self):
        self.assertEqual(self.write_pages(website.PAGES), {"_index.md", *website.PAGES})

    def test_a_document_too_many_or_too_few_stops_the_build(self):
        for names, named in [([*website.PAGES, "other.md"], "other.md"), (["design.md", "spec.md"], "decisions.md")]:
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, named):
                self.write_pages(names)


class Crates(unittest.TestCase):
    def problems(self, **crate):
        return list(website.unpublished([{"name": "scitt"} | crate], lambda name, version: (name, version) == ("scitt", "0.1.0")))

    def test_only_a_published_version_may_be_named(self):
        self.assertEqual(self.problems(state="alpha", version="0.1.0"), [])
        self.assertEqual(self.problems(state="released", version="0.2.0"), ["scitt 0.2.0 is not on crates.io"])

    def test_a_version_goes_with_the_state(self):
        self.assertEqual(self.problems(state="building"), [])
        self.assertEqual(len(self.problems(state="building", version="0.1.0")), 1)
        self.assertEqual(len(self.problems(state="alpha")), 1)


class Check(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = pathlib.Path(directory.name)
        for name in website.REQUIRED:
            path = self.out / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("x")
        self.write("index.html", '<a href="/404.html#here">x</a>')
        self.write("404.html", '<p id="here">x</p>')
        (self.out / ".well-known/security.txt").write_text("Expires: 2027-12-01T00:00:00Z\n")

    def write(self, name, body, head=""):
        page = f'<title>t</title><meta name="description" content="d">{head}<h1>h</h1>{body}'
        (self.out / name).write_text(page)

    def problems(self, today=TODAY):
        return list(website.check(self.out, today))

    def test_a_good_site_has_no_problem(self):
        self.assertEqual(self.problems(), [])

    def test_each_problem_is_found(self):
        for body, expected in [
            ("<script src='/a.js'></script>", "script"),
            ("<style>p{}</style>", "style"),
            ('<p style="color:red">x</p>', "attribute style"),
            ('<p onclick="x()">x</p>', "attribute onclick"),
            ('<img src="https://example.com/a.png">', "another site"),
            ('<a href="/nowhere/">x</a>', "leads nowhere"),
            ('<a href="404.html#gone">x</a>', "names no heading"),
            ("<h1>second</h1>", "one h1"),
            ("<p>A tamper-proof log</p>", "tamper-proof"),
            ("<p>It is <b>Secure</b>.</p>", "Secure"),
        ]:
            with self.subTest(body=body):
                self.write("index.html", body)
                problems = self.problems()
                self.assertTrue(any(expected in p for p in problems), problems)

    def test_what_the_network_would_take_for_an_address_is_marked(self):
        self.write("index.html", "<code>cargo install scitt-client" + "@0.1.0-alpha.1</code>")
        self.assertTrue(any("email_off" in p for p in self.problems()))
        self.write("index.html", "<!--email_off--><code>scitt-client" + "@0.1.0-alpha.1</code><!--/email_off-->")
        self.assertEqual(self.problems(), [])

    def test_style_sheet_from_another_site(self):
        self.write("index.html", "", '<link rel="stylesheet" href="https://example.com/a.css">')
        self.assertTrue(any("another site" in p for p in self.problems()))

    def test_the_title_of_a_drawing_is_not_the_title_of_the_page(self):
        self.write("index.html", "<svg><title>a drawing</title></svg>")
        self.assertEqual(self.problems(), [])

    def test_links_to_other_sites_and_the_security_page_are_fine(self):
        self.write("index.html", '<a href="https://example.com/x">the security page</a>')
        self.assertEqual(self.problems(), [])

    def test_missing_and_hidden_files(self):
        (self.out / "robots.txt").unlink()
        (self.out / ".env").write_text("x")
        self.assertEqual(self.problems(), ["robots.txt is missing", ".env is a hidden file"])

    def test_security_txt_is_renewed_in_time(self):
        self.assertEqual(self.problems(datetime.date(2027, 11, 1)), [])
        self.assertEqual(len(self.problems(datetime.date(2027, 11, 2))), 1)


if __name__ == "__main__":
    unittest.main()
