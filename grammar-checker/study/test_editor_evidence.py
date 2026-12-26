"""Integrity checks for the editor recommendation without redistributing test text."""

import unittest

from study.audit_editor import describe
from study.tables import get


class DecisionEvidence(unittest.TestCase):
    def test_judgments(self):
        audit = get("editor-audit")
        labels = get("editor-labels")
        self.assertEqual(describe(list(labels.values())), audit["all"])
        for name in ("editor", "lt-inline"):
            data = audit[name]
            self.assertEqual(data["n"], get("paired-web")["systems"][name]["changed"])
            self.assertEqual(
                data["both_harmful"] + data["either_harmful"],
                sum(data["by_label"]["H"]),
            )
        self.assertEqual(
            audit["editor"]["n"] + audit["lt-inline"]["n"] - len(labels), 8
        )

    def test_target_counts(self):
        holdout = get("editor-holdout")
        targets = get("target-edits")
        self.assertEqual(targets.keys(), holdout["systems"].keys())
        for name, data in targets.items():
            system = holdout["systems"][name]
            self.assertEqual(data["pairs"], holdout["pairs"])
            self.assertEqual(
                sum(data["repairs_by_type"].values()), data["target_repaired"]
            )
            self.assertTrue(
                system["exact"]
                <= data["target_repaired"]
                <= data["overlapping_token_change"]
                <= system["mutated_changed"]
            )

    def test_replay(self):
        replay = get("typing-replay")
        self.assertEqual(
            replay["matching_single_sentence_results"]
            + replay["excluded_due_to_segmentation"],
            get("editor-holdout")["n"],
        )
        self.assertEqual(replay["duplicate_submissions"], 0)
        self.assertGreater(replay["dismissals_verified"], 0)

    def test_ui_trace(self):
        run = get("visible")
        self.assertEqual(run["n"] * 10, get("editor-holdout")["n"])
        self.assertEqual(run["changed_outputs"], 0)
        self.assertTrue(0 < run["with_suggestions"] < run["n"])
        for quantile in ("p50_ms", "p95_ms", "p99_ms"):
            self.assertGreaterEqual(
                run["visible"][quantile],
                run["round_trip"][quantile] + run["debounce_ms"],
            )
