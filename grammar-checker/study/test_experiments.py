"""Small, offline checks of guardrails, reranking and cost arithmetic."""

import json
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import numpy as np

from study.calibration import features, filter_edits, train
from study.cost import scenarios
from study.editor import Policy, correct, reconstruct, split
from study.scores import interventions
from study.serve import handler


class TestAdapter(unittest.TestCase):
    def setUp(self):
        def apply_tags(tokens, tags):
            return [
                w if t == "$KEEP" else t.removeprefix("$REPLACE_")
                for w, t in zip(tokens, tags, strict=True)
            ]

        context = patch.dict(
            "sys.modules",
            {"gec_tagger.editing": SimpleNamespace(apply_tags_to_sequence=apply_tags)},
        )
        context.start()
        self.addCleanup(context.stop)

    def test_roundtrip(self):
        text = "\tI  can’t use foo-bar v2.4.   "
        words, spans = split(text)
        self.assertIn("n’t", words)
        self.assertEqual(reconstruct(text, words, spans, words), text)

    def test_preserve_nonadjacent_text(self):
        text = "  We  can't ship it. "
        words, spans = split(text)
        self.assertEqual(
            reconstruct(text, words, spans, words[:-2] + ["this", "."]),
            "  We  can't ship this. ",
        )

    def test_dictionary(self):
        guess = lambda batch: [
            [(1, "$REPLACE_LL", 0.99), (2, "$REPLACE_is", 0.98)] for _ in batch
        ]
        self.assertEqual(
            correct(["LLM are new.", ""], guess, Policy(1, 0.75), ["llm"]),
            ["LLM is new.", ""],
        )
        self.assertEqual(
            correct(["V4 are new."], guess, Policy(1, 0.99)), ["V4 are new."]
        )

    def test_cycle(self):
        def flip(batch):
            for _, word in batch:
                yield [(1, "$REPLACE_" + ("yes" if word == "no" else "no"), 0.99)]

        self.assertEqual(correct(["yes", "no"], flip, Policy(3, 0)), ["yes", "no"])

    def test_bad_cardinality(self):
        with self.assertRaises(ValueError):
            correct(["word"], lambda _: [], Policy(1, 0))

    def test_masks(self):
        q = Policy(1, 0.75, True)

        def guesses(batch):
            return [
                [(1, "$REPLACE_name", 0.99), (2, "$REPLACE_be", 0.30)] for _ in batch
            ]

        self.assertEqual(
            correct(["ChatGPT is useful."], guesses, q), ["ChatGPT is useful."]
        )


class TestStudy(unittest.TestCase):
    def test_learn(self):
        beta = train([[1, 1], [1, -1], [1, 0], [1, 0.5]], [1, 0, 0, 1])
        self.assertGreater(beta[1], 0)
        self.assertTrue(np.all(np.isfinite(beta)))
        first = (1, "$REPLACE_test", 1.0)
        self.assertTrue(np.isfinite(features(["word"], first)).all())
        gate = {"coefficients": [0] * len(features(["word"], first)), "threshold": 0}
        self.assertEqual(filter_edits(["word"], [first], gate), [])

    def test_scenario(self):
        q = scenarios(0.16, 126, 39)
        self.assertAlmostEqual(q["peak_rewrite"]["api_usd_per_1000"], 0.2007)
        self.assertAlmostEqual(
            q["off_peak_rewrite"]["gpu_equal_average_requests_per_second"] * 0.10035,
            0.16 * 1000 / 3600,
        )

    def test_mixed_omitted(self):
        rows = [
            {"id": i, "text": "a", "refs": ref}
            for i, ref in enumerate([["a", "a"], ["a", "b"], ["b", "c"]])
        ]
        result = interventions(rows, {0: "c", 1: "c", 2: "c"})
        self.assertEqual(result["exact_on_error"]["count"], 1)
        self.assertEqual(result["clean_changed"]["n"], 1)

    def test_loopback(self):
        with HTTPServer(("127.0.0.1", 0), handler(lambda q: q)) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/probe"
                with urlopen(Request(url, data=b'["Hello."]'), timeout=3) as reply:
                    self.assertEqual(json.load(reply), ["Hello."])
                with self.assertRaises(HTTPError) as error:
                    urlopen(Request(url, data=b"[3]"), timeout=3)
                self.assertEqual(error.exception.code, 400)
            finally:
                server.shutdown()
                thread.join()

    @unittest.skipUnless(
        Path(".cache/int8-distilbert-base-cased/model.onnx").exists()
        and Path(".cache/gt").exists(),
        "prepare the model for smoke testing",
    )
    def test_actual_export(self):
        import sys

        from study.desktop import Desktop

        with patch.object(sys, "path", [str(Path(".cache/gt").resolve()), *sys.path]):
            model = Desktop("compact")
            self.assertEqual(model("She go to the park."), "She goes to the park.")
            quiet = Desktop("quiet")
            original = quiet("She go to the park.")
            self.assertEqual(
                quiet.review("She go to the park."), model("She go to the park.")
            )
            self.assertEqual(quiet("She go to the park."), original)
            model.terms = ["go"]
            self.assertEqual(model("She go to the park."), "She go to the park.")
