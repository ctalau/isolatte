import io
import json
import tempfile
import unittest
from pathlib import Path

from checker import Checker, _sentences
from checker.__main__ import stream
from checker.edits import apply, select
from checker.rules import _nearby, allowed, protected


class Helpers(unittest.TestCase):
    def test_conflicts(self):
        def edit(a, b, replacement):
            return {"start": a, "end": b, "replacement": replacement}

        source = "élan"
        edits = select(
            source,
            [edit(1, 3, "oo"), edit(1, 2, "x"), edit(2, 2, "y"), edit(3, 3, "s"), edit(3, 3, "z")],
        )
        self.assertEqual(apply(source, edits), "éoosn")
        with self.assertRaises(ValueError):
            select(source, [edit(-1, 3, "")])

    def test_nearby(self):
        for typo in ("modelz", "modle", "madel", "modl"):
            self.assertTrue(_nearby(typo, "model"))
        self.assertFalse(_nearby("mood", "model"))

    def test_sentence_offsets(self):
        text = "  Dr. Lee runs.\r\nWhere is she?  Here.  "
        spans = list(_sentences(text))
        self.assertEqual([s for _, s in spans], ["Dr. Lee runs.", "Where is she?", "Here."])
        for i, s in spans:
            self.assertEqual(text[i : i + len(s)], s)

    def test_protected(self):
        for term in (
            "XML",
            "LLMs",
            "ChatGPT",
            "get_data",
            "me@foo.org",
            "slop",
            "https://x/y",
            "foo123",
            "`a apple`",
            "isolatte’s",
        ):
            s = f"We use {term}."
            blocks = list(protected(s, {"isolatte", "slop"}))
            self.assertFalse(allowed({"start": 7, "end": 8}, blocks), term)
            self.assertTrue(allowed({"start": 3, "end": 6}, blocks))


@unittest.skipUnless(Path(".cache/pb/model.int8.onnx").is_file(), "Run python -m checker.setup")
class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = Checker()

    def test_edit_offsets(self):
        s = "😀 We agree.\n\n  My brother have two cat."
        result = self.model.check(s)
        self.assertEqual(
            [(e["original"], e["replacement"]) for e in result], [("have", "has"), ("cat", "cats")]
        )
        for e in result:
            self.assertEqual(e["original"], s[e["start"] : e["end"]])
        self.assertEqual(apply(s, result), "😀 We agree.\n\n  My brother has two cats.")

    def test_incremental(self):
        model = self.model
        doc = "\n".join(f"Item {i}." for i in range(310))
        # Count evaluations without spending hundreds of model calls.
        cache = model._cached
        from unittest.mock import Mock

        model._cached = Mock(return_value=[])
        try:
            model.check(doc)
            model._cached.reset_mock()
            model.check(doc.replace("Item 6.", "Changed."))
            model._cached.assert_called_once_with("Changed.")
        finally:
            model._cached = cache
            model._previous.clear()
        text = "She have two cat"
        self.assertTrue(all(e["end"] < len(text) for e in model.check(text, typing=True)))
        self.assertEqual(model.correct(text), "She has two cats")
        edits = model.check(text)
        edits[0]["replacement"] = "corrupted"
        self.assertEqual(model.correct(text), "She has two cats")

    def test_technical(self):
        self.assertEqual(
            self.model.correct("An LLM can produce slop. ChatGPT is an LLM."),
            "An LLM can produce slop. ChatGPT is an LLM.",
        )
        self.assertEqual(
            self.model.correct("The LLM have five layers."), "The LLM has five layers."
        )
        self.assertEqual(
            self.model.correct("I look forward to hear from you."),
            "I look forward to hearing from you.",
        )
        self.assertEqual(
            self.model.correct("I think that that is fine."), "I think that that is fine."
        )
        self.assertEqual(self.model.correct("I am very very sure."), "I am very very sure.")

    def test_code(self):
        code = "```\nShe have an dog.\n```\n"
        self.assertEqual(self.model.correct(code + "He have two dogs."), code + "He has two dogs.")
        self.assertEqual(self.model.check("`He have two cats.`"), [])
        self.assertEqual(self.model.check("x" * 1200), [])
        self.assertEqual(self.model.check("`a. the the copy`"), [])
        self.assertEqual(self.model.check("`" + "x " * 330 + "the the copy`"), [])

    def test_dictionary(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "sub" / "words"
            c = Checker(dictionary=path)
            s = "We use isolatte. She have two cats."
            self.assertTrue(any(e["original"] == "isolatte" for e in c.check(s)))
            c.learn("isolatte.")
            c.learn("isolatte")
            self.assertEqual(path.read_text(), "isolatte\n")
            self.assertEqual(c.correct(s), "We use isolatte. She has two cats.")
            self.assertEqual(
                Checker(dictionary=path).correct(s), "We use isolatte. She has two cats."
            )
            with self.assertRaises(ValueError):
                c.learn("two\nwords")

    def test_stream(self):
        out = io.StringIO()
        stream(self.model, ["null", "broken", '{"text":"She have a new idea."}'], out)
        a, b, c = map(json.loads, out.getvalue().splitlines())
        self.assertIn("error", a)
        self.assertIn("error", b)
        self.assertEqual(c["corrected"], "She has a new idea.")
