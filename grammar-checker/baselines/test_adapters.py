"""Offline smoke tests for the pinned engines, with no automatic downloads."""

import unittest
from importlib.util import find_spec

from baselines.languagetool import JAR, LanguageTool


def applied(text, edits):
    for edit in sorted(edits, key=lambda e: e["start"], reverse=True):
        text = text[: edit["start"]] + edit["replacement"] + text[edit["end"] :]
    return text


@unittest.skipUnless(find_spec("harper"), "Install harper-py first")
class HarperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from baselines.harper import Harper

        cls.checker = Harper()

    def test_insert_replace_delete(self):
        text = "😄 She has an plan. However we should go ."
        edits = self.checker.check(text)
        self.assertEqual(applied(text, edits), "😄 She has a plan. However, we should go.")
        self.assertIn("DiscourseMarkers", [edit["rule"] for edit in edits])

    def test_dictionary_preserves_adjacent_grammar(self):
        text = "We use Isolatte for an test."
        self.assertIn("SpellCheck", [e["rule"] for e in self.checker.check(text)])
        self.checker.add_words(["Isolatte"])
        self.assertEqual(applied(text, self.checker.check(text)), "We use Isolatte for a test.")


@unittest.skipUnless(JAR.is_file() and find_spec("jpype"), "Set up LanguageTool first")
class LanguageToolTests(unittest.TestCase):
    def test_utf16_offsets_and_empty_input(self):
        checker = LanguageTool()
        text = "😄 She has an plan."
        self.assertEqual(applied(text, checker.check(text)), "😄 She has a plan.")
        self.assertEqual(checker.check(""), [])
        self.assertEqual(checker.check("The cat is on the mat."), [])
