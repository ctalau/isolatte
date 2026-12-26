"""Offline checks for the held-out technical editing diagnostic."""

import json
import unittest

import numpy as np

from study import editor_report as report


class EditorReport(unittest.TestCase):
    def setUp(self):
        self.blind = {"a": "an example", "b": "a example", "c": "new sample"}
        self.pair = {
            "id": "p.html#1",
            "source_id": "a",
            "error_id": "b",
            "text": self.blind["a"],
            "corrupted": self.blind["b"],
            "category": "article",
        }
        self.controls = [{"id": "q.html#2", "source_id": "c"}]

    def score(self, **predictions):
        return report.analyze(
            self.blind,
            [self.pair],
            self.controls,
            {report.REFERENCE: self.blind, **predictions},
            replicates=32,
        )

    def test_exact_and_joint_are_whole_string_tests(self):
        for source, corrected, expected in [
            ("an example", "a example", (False, False, False, False)),
            ("an example", "an example.", (False, False, False, True)),
            ("an example.", "an example", (True, False, True, True)),
            ("an example", "an example", (True, True, False, True)),
        ]:
            self.assertEqual(
                report.paired(self.pair, {"a": source, "b": corrected}), expected
            )

    def test_matched_comparisons_and_separate_controls(self):
        systems = self.score(
            inline=dict(self.blind, b="an example"),
            **{
                "lt-inline": dict(
                    self.blind, a="an example.", b="an example", c="other"
                )
            },
        )["systems"]
        editor = systems["inline"]
        self.assertEqual(editor["vs_lt"]["joint"]["ci95_pp"], [100, 100])
        self.assertEqual(editor["vs_lt"]["untouched_changed"]["delta_pp"], 0)
        safe = editor["vs_safeguards"]
        self.assertEqual(safe["exact"]["delta_pp"], 0)
        self.assertEqual(safe["joint"]["delta_pp"], 100)
        self.assertEqual(safe["paired_changed"]["delta_pp"], -100)
        self.assertEqual(safe["untouched_changed"]["ci95_pp"], [-100, -100])
        self.assertEqual(systems["lt-inline"]["untouched_per_1000_words"], 500)

    def test_invalid_predictions_and_pages(self):
        for output in (
            {"a": "an example"},
            dict(self.blind, b=None),
            dict(self.blind, d=""),
        ):
            with self.assertRaises(ValueError):
                self.score(inline=output)
        for key in ["p", "q#1#2", "#2", "r#bad"]:
            with self.assertRaises(ValueError):
                report.source_page({"id": key})

    def test_resampling_never_splits_pages(self):
        pages = report.grouped_counts(
            [{"id": "a#1"}, {"id": "b#2"}, {"id": "a#2"}],
            np.array([[1, 1], [1, 0], [1, 1]]),
        )
        draws = report.bootstrap(np.random.default_rng(42), pages, 128)
        self.assertEqual(set(map(tuple, draws)), {(4, 4), (3, 2), (2, 0)})

    def test_reject_invalid_timings(self):
        stats = {"n": 3, "p50_ms": 1, "p95_ms": 2, "p99_ms": 3, "peak_rss_mib": 42}
        self.assertEqual(report.timings("harper", stats, 3), stats)
        for diff in (
            {"n": 4},
            {"p50_ms": 2.1},
            {"p99_ms": float("nan")},
            {"peak_rss_mib": 0},
        ):
            with self.assertRaises(ValueError):
                report.timings("harper", stats | diff, 3)

    def test_published_results_reconcile(self):
        result = json.loads(report.OUT.read_text())
        self.assertEqual(report.render(result), report.DOC.read_text())
        self.assertEqual(result["input_sha256"], report.HASHES)
        self.assertEqual(result["n"], 1020)
        self.assertEqual(result["n"], 2 * result["pairs"] + result["controls"])
        self.assertEqual(
            result["categories"], dict.fromkeys(report.corpus.CATEGORIES, 60)
        )
        self.assertEqual(result["predictions_sha256"].keys(), report.NAMES.keys())
        self.assertEqual(result["systems"].keys(), report.NAMES.keys())
        for name, stats in result["systems"].items():
            if name != "inline":
                self.assertEqual(
                    report.timings(name, stats["timing"], 1020), stats["timing"]
                )
            for key in report.PAIR_METRICS:
                self.assertEqual(
                    stats[key], sum(r[key] for r in stats["by_category"].values())
                )
            for category, row in stats["by_category"].items():
                n = result["categories"][category]
                self.assertTrue(
                    0 <= row["joint"] <= row["exact"] <= row["mutated_changed"] <= n
                )
                self.assertLessEqual(row["joint"] + row["paired_changed"], n)
            for field, ref in [
                ("vs_lt", report.REFERENCE),
                ("vs_safeguards", "lt-inline"),
                ("vs_desktop", "desktop"),
            ]:
                if field not in stats:
                    continue
                other = result["systems"][ref]
                for key in (*report.PAIR_METRICS, "untouched_changed"):
                    size = result["controls" if key == "untouched_changed" else "pairs"]
                    self.assertAlmostEqual(
                        stats[field][key]["delta_pp"],
                        100 * (stats[key] - other[key]) / size,
                        delta=0.00001,
                    )
