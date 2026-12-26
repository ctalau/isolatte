"""Regression checks that need only the committed aggregate files."""

import unittest
from pathlib import Path

from study.tables import ALL, CPU, GPU, generate, get, record


class PublishedResults(unittest.TestCase):
    def test_tables(self):
        article = Path("study/PAPER.md").read_text()
        for name, value in generate().items():
            with self.subTest(table=name):
                self.assertIn(value, article)

    def test_counts(self):
        uncertainty = get("uncertainty")
        self.assertEqual(len(uncertainty["comparisons"]), 14)
        inputs = set()
        for name in ALL:
            with self.subTest(profile=name):
                r = record(name)
                web = r["cweb_full"]
                self.assertEqual(web["n"], 6845)
                self.assertEqual(web["consensus"]["gold"], 803)
                self.assertEqual(r["web"]["clean_changed"]["n"], 4335)
                for key in ["correction", "detection", "generic", "sponsored"]:
                    v = web[key]
                    score = 5 * v["tp"] / (5 * v["tp"] + 4 * v["fp"] + v["fn"])
                    self.assertAlmostEqual(score, v["f05"], delta=0.000051)
                self.assertEqual(r["paired"]["all"]["pairs"], 1578)
                self.assertEqual(r["macro_m2"]["all"]["items"], 263)
                self.assertEqual(
                    r["predictions_sha256"], uncertainty["predictions_sha256"][name]
                )
                if name in CPU + GPU:
                    inputs.add(r["source_sha256"])
                    self.assertEqual(r["n"], 12160)
                if name in GPU:
                    service = get(name + "-service")
                    self.assertEqual(service["paragraph_ms"]["n"], 245)
                    self.assertEqual(service["n"], 12160)
                if name in CPU:
                    worker = get(name + "-worker")
                    self.assertEqual(worker["paragraphs"]["n"], 245)
                    self.assertEqual(worker["output_differences"], 0)
        self.assertEqual(len(inputs), 1)
