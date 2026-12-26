"""Optional integrations use only locally installed or cached resources."""

import hashlib
import unittest
from ctypes.util import find_library
from importlib.util import find_spec

from baselines.languagetool import JAR
from baselines.office import CACHE, DICTIONARY, engine
from baselines.office_lightproof import PROGRAM
from checker.edits import apply, select

HUNSPELL = find_library("hunspell-1.7") and all(
    (CACHE / f).is_file() for f in DICTIONARY
)


class OfficeTests(unittest.TestCase):
    @unittest.skipUnless(HUNSPELL, "Set up Hunspell first")
    def test_dictionary_and_boundaries(self):
        checker = engine("hunspell")
        source = "🗂️ The mesage isn't at https://wrong.example/mispelled or misp3lled."
        edits = checker.check(source)
        self.assertEqual(len(edits), 1)
        self.assertEqual(apply(source, edits), source.replace("mesage", "message"))
        self.assertEqual(checker.check("She walk to school."), [])

    @unittest.skipUnless(
        HUNSPELL and JAR.is_file() and find_spec("jpype"), "Set up Hunspell and LT"
    )
    def test_hybrid_spelling_source(self):
        checker = engine("hunspell-lt")
        text = "She walk to school. The mesage was sent."
        edits = checker.check(text)
        self.assertEqual(
            apply(text, select(text, edits)),
            "She walks to school. The message was sent.",
        )
        self.assertIn("HUNSPELL_EN_US", [e["rule"] for e in edits])
        self.assertFalse(
            any(
                r.isDictionaryBasedSpellingRule()
                for r in checker.grammar.tool.getAllActiveRules()
            )
        )

    @unittest.skipUnless((PROGRAM / "python").is_file(), "Set up LibreOffice first")
    def test_uno_offsets_spelling_and_shutdown(self):
        bundled = PROGRAM.parent / "share/extensions/dict-en"
        for name in ("en_US.aff", "en_US.dic"):
            self.assertEqual(
                hashlib.sha256((bundled / name).read_bytes()).hexdigest(),
                DICTIONARY[name],
            )
        checker = engine("lightproof")
        try:
            self.assertEqual(checker.check(""), [])
            text = "😀 We use an test for the the API. Check the mesage."
            edits = checker.check(text)
            self.assertEqual(
                apply(text, select(text, edits)),
                "😀 We use a test for the API. Check the message.",
            )
            self.assertEqual(checker.check("Try a3b2c."), [])
        finally:
            checker.close()
        self.assertIsNotNone(checker.proc.poll())
