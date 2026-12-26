"""Offline checks for the paid Jev decision runner."""

import tempfile
import unittest
from pathlib import Path

from bench import jev


class JevTests(unittest.TestCase):
    def test_questions_match_bekko_with_no_metadata(self):
        message = jev.payload("These are public examples.")
        self.assertEqual(message["state"], {"sentence": "These are public examples."})
        self.assertEqual(set(message), {"state", "questions", "provider", "model"})
        self.assertFalse(message["provider"]["allow_fallbacks"])
        q = message["questions"]["q"]
        self.assertEqual(q["type"], "noul")
        self.assertEqual(set(q["criteria"]), {"true", "false"})
        js = (Path(jev.__file__).parent / "decision.mjs").read_text()
        for value in (q["instructions"], *q["criteria"].values()):
            self.assertIn(value, js)

    def test_unmatched_request_stays_reserved(self):
        cost = jev.reserve(jev.payload("Hi."))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "ledger.jsonl"
            with path.open("a+") as stream:
                _, _, book = jev.open_run(stream, cost)
                book({"id": "first", "reserved": cost})
            with path.open("a+") as stream:
                records, done, book = jev.open_run(stream, cost)
                self.assertEqual(done, {})
                self.assertEqual(len(records), 1)
                with self.assertRaises(RuntimeError):
                    book({"id": "retry", "reserved": cost})

    def test_semantics_and_charge(self):
        response = {
            "provider": "TypeSafe",
            "model": jev.PINNED,
            "usage": {"cost": 0.000006867, "input_tokens": 327, "output_tokens": 20},
            "answers": {"q": {"type": "noul", "noul": 0.71}},
        }
        record = jev.parse(response, 7000)
        self.assertEqual(record["cost"], 6867)
        self.assertEqual(record["p"], 0.71)
        with self.assertRaises(ValueError):
            jev.parse(response, 6866)
        for invalid in [True, -0.5, 1.01, float("nan")]:
            response["answers"]["q"]["noul"] = invalid
            with self.assertRaises(ValueError):
                jev.parse(response, 7000)
        response["answers"]["q"] = {"type": "refusal"}
        with self.assertRaises(ValueError):
            jev.parse(response, 7000)
