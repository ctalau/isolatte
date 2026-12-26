"""Recompute the aggregate claims without downloading models or product data."""

import csv
import unittest
from collections import Counter
from pathlib import Path

from study.sahu_data import PRODUCTS, SHA256
from study.sahu_score import CATEGORIES, MODELS, first_and_all, hit, matched, typography
from study.tables import get
from study.wu_sensitivity import windows


class PaperComparison(unittest.TestCase):
    def test_scoring(self):
        row = {"text": "She run.", "refs": ["She runs.", "She ran."]}
        self.assertTrue(hit(row, " She  ran. "))
        self.assertFalse(hit(row, "She runs"))
        self.assertFalse(hit(row, "She Runs."))
        self.assertFalse(hit({"text": "No.", "refs": ["No."]}, "No."))
        self.assertEqual(typography(" ‘I’ , you . "), "'I', you.")
        self.assertEqual(first_and_all("abc", []), ("abc", "abc"))
        edits = [
            {"start": 2, "end": 3, "replacement": "y"},
            {"start": 0, "end": 1, "replacement": "x"},
        ]
        self.assertEqual(first_and_all("abc", edits), ("xbc", "xby"))

    def test_input_cluster(self):
        rows = [{"text": t} for t in ("a", "a", "b", "c")]
        comparison = matched(
            rows, [True, True, True, False], [False, False, True, False]
        )
        self.assertEqual(comparison["delta_pp"], 50)
        self.assertEqual(comparison["p"], 1)
        self.assertEqual(comparison["both"], 1)

    def test_paper_scores(self):
        report = get("sahu")
        self.assertEqual(report["workbook_sha256"], SHA256)
        self.assertEqual(get("sahu-trace")["input_sha256"], report["run_sha256"])
        self.assertEqual(
            (report["n"], report["unique"], report["references"]), (500, 499, 565)
        )
        stats = report["systems"]
        self.assertEqual(set(stats), set(PRODUCTS + MODELS))
        self.assertEqual(
            [stats[k]["correct"] for k in PRODUCTS], [222, 173, 193, 180, 144]
        )
        for item in stats.values():
            by_cat = item["by_category"]
            self.assertEqual(set(by_cat), set(CATEGORIES))
            self.assertEqual(item["correct"], sum(by_cat.values()))
            self.assertEqual(
                item["correct"], item["without_spelling"] + by_cat["Spelling Error"]
            )
            self.assertEqual(item["accuracy_pct"], item["correct"] / 5)
            if item["source"] == "run":
                self.assertLessEqual(item["correct"], item["changed"])
                self.assertLessEqual(
                    abs(item["correct"] - item["all_correct"]), item["multi"]
                )
        self.assertEqual(len(report["comparisons"]), 10)
        for c in report["comparisons"]:
            self.assertEqual(c["first_only"] + c["both"], stats[c["first"]]["correct"])
            self.assertEqual(
                c["second_only"] + c["both"], stats[c["second"]]["correct"]
            )
            self.assertEqual(c["delta_pp"], (c["first_only"] - c["second_only"]) / 5)
            self.assertTrue(0 <= c["p"] <= c["holm_p"] <= 1)

    def test_individual_outcomes(self):
        path = Path(__file__).parent / "results/sahu-outcomes.csv"
        with path.open(newline="") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(
            [r["id"] for r in rows], [f"sahu-{i:03d}" for i in range(1, 501)]
        )
        for name in MODELS:
            counts = Counter(r[name] for r in rows)
            stats = get("sahu")["systems"][name]
            self.assertEqual(counts["match"], stats["correct"])
            self.assertEqual(counts["unchanged"], 500 - stats["changed"])
            self.assertEqual(counts["other"], stats["changed"] - stats["correct"])

    def test_measured_walkthrough(self):
        from checker.edits import apply
        from checker.inline import Inline

        trace = get("sahu-trace")
        gate = get("web-gate")
        self.assertEqual(trace["threshold"], gate["threshold"])
        self.assertEqual(gate["n_train_edits"], 1309)
        self.assertEqual(gate["calibration_above"], 32)
        examples = {r["text"]: r for r in trace["examples"]}
        for row in examples.values():
            for candidate in row["candidates"]:
                self.assertEqual(
                    candidate["passes"], candidate["score"] >= trace["threshold"]
                )
        self.assertEqual(
            examples["She go to school every day."]["output"],
            "She goes to school every day.",
        )
        sentence = "The LLMs is ready."
        web = examples[sentence]["output"]
        self.assertEqual(web, sentence)
        self.assertEqual(
            apply(sentence, Inline().suggestions(sentence, web)),
            "The LLMs are ready.",
        )
        # The frozen model's failure is explicitly documented in the article.
        self.assertEqual(
            examples["We need to discusses the results."]["output"],
            "We need to discusse the results.",
        )

    def test_anchor_bounds(self):
        blocks = ["S sample"] * 200
        blocks[17] = "S exercising is helpful for family potential disease"
        blocks[44] = "S constructs of the family and kinship are a social construct"
        self.assertEqual(windows(blocks), list(range(18)))
        for runs in get("wu-sensitivity")["systems"].values():
            self.assertEqual([r["first"] for r in runs], list(range(1, 19)))
            for run in runs:
                p, r = run["Precision"], run["Recall"]
                self.assertAlmostEqual(
                    run["F_0.5"], 5 * p * r / (p + 4 * r), delta=0.00015
                )
