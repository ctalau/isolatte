"""Standard metric checks. Optional score dependencies are isolated from the editor."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

from bench import standard as s

ERRANT = importlib.util.find_spec("errant")
GLEU = all(importlib.util.find_spec(lib) for lib in ("nltk", "scipy", "numpy"))


class SourceTests(unittest.TestCase):
    def test_native_boundaries_and_new_tokens(self):
        def changed(block):
            self.assertEqual(block, "left.")
            return ["left", "."]

        self.assertEqual(
            s.retokenize(
                'She said "no" and left!',
                "She said `` no '' and left !",
                'She said "no" and left.',
                changed,
                ptb=True,
            ),
            "She said `` no '' and left .",
        )
        with self.assertRaises(ValueError):
            s.retokenize("he", "she", "he", changed)

    def test_reject_incomplete_and_duplicate_ids(self):
        with self.assertRaises(ValueError):
            s.require_all({"jfleg-0002": "A"}, [{"id": "jfleg-0001"}], "jfleg-")
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "out.jsonl"
            path.write_text('{"id":"a","corrected":"A"}\n' * 2)
            with self.assertRaises(ValueError):
                s.predictions(path)


@unittest.skipUnless(ERRANT, "Use the scoring environment")
class ErrantTests(unittest.TestCase):
    def test_detection_and_multiple_references(self):
        line = "S The dog run .\n"
        edit = "A 2 3|||R:VERB:SVA|||{}|||REQUIRED|||-NONE-|||{}"
        ref = line + edit.format("runs", 0) + "\n" + edit.format("ran", 1)
        hyp = line + edit.format("ran", 0)
        pairs = [(hyp, ref)]
        self.assertEqual(s.compare(pairs)["tp"], 1)
        self.assertEqual(s.compare(pairs, coder=0)["tp"], 0)
        self.assertEqual(s.compare(pairs, coder=0, detection=True)["tp"], 1)
        with self.assertRaises(ValueError):
            s.compare([(hyp.replace("dog", "cat"), ref)])

    def test_exact_consensus(self):
        def edits(*items):
            return "S The dog run .\n" + "\n".join(
                f"A {a} {b}|||{category}|||{correction}|||REQUIRED|||-NONE-|||{coder}"
                for a, b, category, correction, coder in items
            )

        a = (2, 3, "R:VERB:SVA", "runs", 0)
        b = (2, 3, "R:VERB:SVA", "runs", 1)
        hyp = edits((2, 3, "R:OTHER", "runs", 0))
        pairs = [
            (hyp, edits(a, a, b)),  # Ignore duplicate lines and the system label.
            (hyp, edits(a, (2, 3, "M:VERB:SVA", "runs", 1))),
            (hyp, edits(a, (2, 3, "R:VERB:SVA", "ran", 1))),
            (hyp, edits(a, (2, 2, "R:VERB:SVA", "runs", 1))),
            (edits((2, 3, "R:VERB:SVA", "ran", 0)), edits(a, b)),
            (hyp, edits((-1, -1, "noop", "-NONE-", 0), (-1, -1, "noop", "-NONE-", 1))),
        ]
        report = s.consensus(pairs)
        self.assertEqual(report["gold"], 2)
        self.assertEqual(report["matched"], 1)
        self.assertEqual(
            report["categories"], {"VERB:SVA": {"gold": 2, "matched": 1, "recall": 0.5}}
        )
        self.assertIsNone(s.consensus([])["recall"])

    @unittest.skipUnless(
        all((s.CACHE / f"CWEB-{k}.test.m2").is_file() for k in "GS"),
        "Run the CWEB scorer to download the annotations",
    )
    def test_cweb_all_input_boundaries(self):
        cases = list(s.full_cweb())
        self.assertEqual(len(cases), 6845)
        identity = {r["id"]: r["text"] for r in cases}
        for hyp, _ in s.cweb_pairs(identity, cases):
            self.assertIn("|||noop|||", hyp)


@unittest.skipUnless(GLEU and (s.CACHE / "gleu.py").is_file(), "Run the JFLEG scorer first")
class GleuTests(unittest.TestCase):
    def test_native_boundaries_and_noop_score(self):
        data = list(s.rows(s.CACHE / "jfleg.jsonl"))
        raw = (s.CACHE / "test.src").read_text(encoding="utf-8").splitlines()
        for row, tokens in zip(data, raw, strict=True):
            text = row["text"]
            restored = s.retokenize(text, tokens, text, str.split, ptb=True)
            self.assertEqual(restored.split(), tokens.split())
        identity = {r["id"]: r["text"] for r in data}
        self.assertEqual(s.jfleg(identity)["gleu"], 0.404740)
