"""Offline regression tests for the second proofreading experiment."""

import unittest

from study.sahu_score import RESULTS
from study.tables import get
from study.tour_check import suggest
from study.tour_report import render
from study.tour_score import pr, vote


class Tournament(unittest.TestCase):
    def test_vote(self):
        t = "I are a student."
        corrected = "I am a student."
        self.assertEqual(vote(t, [corrected, corrected, t], 2), corrected)
        self.assertEqual(vote(t, [corrected, corrected, t], 3), t)

    def test_live_paths(self):
        for mode, calls in [
            ("f1", 7),
            ("f05", 7),
            ("recall", 7),
            ("vote2", 5),
            ("strict", 1),
            ("judge", 5),
        ]:
            answer = suggest(
                "I are ready.",
                mode,
                lambda *a: {"corrected": "I am ready.", "usd": 0.01},
            )
            self.assertEqual(answer["corrected"], "I am ready.")
            self.assertEqual(answer["calls"], calls)
            self.assertAlmostEqual(answer["usd"], 0.01 * calls)
            self.assertEqual(answer["edits"][0]["replacement"], "am")

    def test_totals(self):
        results = get("tour")
        for part in ("web", "confirm", "web_second", "confirm_second"):
            self.assertEqual(len({r["targets"] for r in results[part].values()}), 1)
            for s in results[part].values():
                self.assertEqual(s["clean"], 250)
                for k, v in pr(s["correct"], s["attempts"], s["targets"]).items():
                    self.assertEqual(s[k], v)
        for r in results["test"].values():
            self.assertEqual(r["deck"]["correct"], sum(r["categories"].values()))
            self.assertEqual(r["det"]["correct"] + r["extra"], r["deck"]["attempts"])
            self.assertEqual(
                r["sahu"]["correct"],
                r["historical"]["first_only"] + r["historical"]["both"],
            )
        self.assertEqual(results["test"]["critic"]["deck"]["correct"], 222)
        self.assertEqual(results["test"]["critic"]["sahu"]["correct"], 306)

    def test_report(self):
        self.assertEqual(render(), (RESULTS.parent / "Tournament.md").read_text())
