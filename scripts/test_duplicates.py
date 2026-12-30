# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Tests of check_duplicates.py."""

import pathlib
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_duplicates  # noqa: E402

BODY = """(input: &[u8; 4], limit: usize) -> Result<usize, Error> {
    // A comment with a brace }
    let mut total = 0;
    for (index, byte) in input.iter().enumerate() {
        if *byte == b'}' || index > limit {
            return Err(Error::new("a } in a text", index));
        }
        total += usize::from(*byte) * 31;
        if total > MAXIMUM {
            total -= MAXIMUM;
        }
    }
    match total {
        0 => Err(Error::new("nothing", 0)),
        1..=9 => Ok(total + 1),
        _ => Ok(total),
    }
}
"""


class Duplicates(unittest.TestCase):
    def pairs(self, *files):
        found = [f for number, text in enumerate(files) for f in check_duplicates.functions(f"{number}.rs", text)]
        return check_duplicates.duplicates(found)

    def test_a_copy_under_another_name_is_found(self):
        self.assertEqual(self.pairs(f"fn one{BODY}", f"fn two{BODY}"), {"0.rs one = 1.rs two"})

    def test_a_copy_with_other_names_numbers_and_texts_is_found(self):
        copy = BODY.replace("total", "sum").replace("byte", "octet").replace("31", "7").replace("nothing", "empty")
        self.assertEqual(self.pairs(f"fn one{BODY}fn two{copy}"), {"0.rs one = 0.rs two"})

    def test_other_code_is_not(self):
        other = BODY.replace("for (index, byte) in input.iter().enumerate()", "while let Some((index, byte)) = next()")
        other = other.replace("total -= MAXIMUM;", "break;").replace("1..=9 => Ok(total + 1),", "")
        self.assertEqual(self.pairs(f"fn one{BODY}", f"fn two{other}"), set())

    def test_the_same_shape_over_other_things_is_not(self):
        words = {word for word in check_duplicates.re.findall(r"[A-Za-z_]\w+", BODY)} - check_duplicates.KEYWORDS
        other = BODY
        for word in sorted(words, key=len, reverse=True):
            other = check_duplicates.re.sub(rf"\b{word}\b", f"{word}_x", other)
        self.assertEqual(self.pairs(f"fn one{BODY}", f"fn two{other}"), set())

    def test_short_functions_and_tests_do_not_count(self):
        self.assertEqual(self.pairs("fn one() { a(); }", "fn two() { a(); }"), set())
        self.assertEqual(self.pairs(f"fn one{BODY}#[cfg(test)]\nmod tests {{ fn two{BODY} }}"), set())

    def test_a_function_ends_at_its_own_brace(self):
        raw = BODY.replace('"nothing"', 'r#"{ " {"#').replace("b'}'", "b'\\''")
        names = [f.label for f in check_duplicates.functions("a.rs", f"fn one{raw}trait T {{ fn none(&self); }}\nfn two{raw}")]
        self.assertEqual(names, ["a.rs one", "a.rs two"])

    def test_a_new_pair_and_a_line_without_a_pair_are_problems(self):
        self.assertEqual(list(check_duplicates.problems({"a = b"}, {"a = b"})), [])
        new, gone = check_duplicates.problems({"a = b"}, {"c = d"})
        self.assertIn("new duplicate: a = b", new)
        self.assertIn("c = d", gone)


if __name__ == "__main__":
    unittest.main()
