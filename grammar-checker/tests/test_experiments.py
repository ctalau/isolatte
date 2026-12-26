"""Invariants for the comparison runs. No provider credentials or network calls required."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bench import luna, outcomes, paragraphs, usage
from bench.data.fetch import CACHE


class BudgetTests(unittest.TestCase):
    def test_blind_request(self):
        r = luna.payload("Find the answer. 📝")
        self.assertEqual(
            r["messages"],
            [
                {"role": "system", "content": luna.PROMPT},
                {"role": "user", "content": "Find the answer. 📝"},
            ],
        )
        self.assertEqual(r["provider"]["only"], ["OpenAI"])
        self.assertFalse(r["provider"]["allow_fallbacks"])
        self.assertGreater(luna.reserve(r), r["max_tokens"] * 0.5 / 1e6)
        self.assertNotEqual(luna.fingerprint(r), luna.fingerprint(luna.payload("Other")))

    def test_ledger_survives_restart(self):
        req = luna.payload("A")
        limit = luna.reserve(req) * 1.5
        with tempfile.TemporaryDirectory() as work, patch.object(luna, "CACHE", Path(work)):
            with luna.ledger(limit) as book:
                book("first", req)
            with luna.ledger(limit) as book, self.assertRaises(RuntimeError):
                book("second", req)
            self.assertEqual(len((Path(work) / "reservations.jsonl").read_text().splitlines()), 1)

    def test_stale_outputs(self):
        with tempfile.TemporaryDirectory() as work, patch.object(luna, "CACHE", Path(work)):
            folder = Path(work) / "sentences"
            folder.mkdir()
            (folder / "a.json").write_text(json.dumps({"id": "a", "hash": "stale"}))
            with self.assertRaises(ValueError):
                luna.read_group("sentences", [{"id": "a", "text": "A"}])

    def test_usage_denominator(self):
        def row(cost):
            return {
                "workers": 1,
                "fallback": False,
                "ms": 12,
                "usd": cost,
                "prompt": 8,
                "cached": 0,
                "completion": 5,
            }

        stats = usage.paired(
            [{"id": "P", "text": "Two sentences.", "sentence_ids": ["a", "b"]}],
            {"P": row(0.00003)},
            {"a": row(0.00002), "b": row(0.00002)},
        )
        self.assertEqual(stats["saving_percent"], 25)
        self.assertEqual(stats["split_usd_per_paragraph"]["mean"], 0.00004)
        self.assertEqual(stats["sentences"]["n"], 2)


class EvaluationTests(unittest.TestCase):
    def test_paragraph_alignment(self):
        row = {
            "id": "p",
            "text": "He go. Ok.",
            "sentence_ids": ["a", "b"],
            "refs": ["He goes. Ok."],
        }
        split = {"a": "He goes.", "b": "Ok."}
        stats = paragraphs.compare([row], split, {"p": row["text"]})
        self.assertEqual(stats["sentences"]["tp"], 1)
        self.assertEqual(stats["paragraph"]["fn"], 1)
        self.assertEqual(stats["different_outputs"], 1)
        with self.assertRaises(ValueError):
            paragraphs.compare([row], split, {})

    @unittest.skipUnless(
        (CACHE / "conll14.jsonl").exists() and (CACHE / "conll14st-test-data.tar.gz").exists(),
        "Prepare corpora",
    )
    def test_official_layout(self):
        data = paragraphs.paragraphs()
        self.assertEqual(len(data), 245)
        self.assertEqual(len({r["doc"] for r in data}), 50)
        self.assertEqual(len({i for r in data for i in r["sentence_ids"]}), 1305)

    def test_threshold_and_mixed_references(self):
        data = [
            {"id": "a", "text": "A", "refs": ["B", "C"]},
            {"id": "b", "text": "B", "refs": ["B", "B"]},
            {"id": "c", "text": "C", "refs": ["C", "D"]},
        ]
        d = outcomes.detection(data, {"a": 0.5, "b": 0.5, "c": 0})
        self.assertEqual([d[k] for k in ("tp", "fp", "excluded")], [1, 1, 1])
        self.assertEqual(d["auroc"], 0.5)
        self.assertEqual(outcomes.auc([1, 1], [0, 0]), 1)
        self.assertEqual(outcomes.auc([0], [1]), 0)

    def test_paired_fixes(self):
        data = [
            {"id": "a", "text": "dont", "refs": ["don't"]},
            {"id": "b", "text": "b", "refs": ["B"]},
            {"id": "c", "text": "c", "refs": ["c"]},
        ]
        result = outcomes.technical(
            data, {"a": "don’t", "b": "B", "c": "C"}, {"a": "don't", "b": "b", "c": "c"}
        )
        self.assertEqual(result["system_only"], 1)
        self.assertEqual(result["lt_6_8_only"], 1)
        self.assertEqual(result["both_fixed"], 0)
        self.assertEqual(result["apostrophe_normalized"]["count"], 2)
        self.assertEqual(result["clean_changed"]["count"], 1)
        self.assertGreater(outcomes.rate(0, 50)["wilson95"][1], 0)


class DecisionTests(unittest.TestCase):
    def test_equivalent_prompts(self):
        from bench import jev, kev_probe

        probe = kev_probe.request("The two probes match.")
        external = jev.payload("The two probes match.")
        self.assertEqual(probe["state"], external["state"])
        self.assertEqual(probe["questions"]["proofread"], external["questions"]["q"])
        self.assertEqual(set(probe), {"state", "questions"})
        # The JS wrapper renders the same question with the upstream Bekko runtime.
        js = (Path(__file__).parents[1] / "bench/decision.mjs").read_text()
        self.assertIn(kev_probe.QUESTION["instructions"], js)
        for option in kev_probe.QUESTION["criteria"].values():
            self.assertIn(option, js)

    def test_check_decision_coverage(self):
        data = {
            "sample": [
                {"id": "a", "text": "A", "refs": ["B"]},
                {"id": "b", "text": "B", "refs": ["B"]},
            ]
        }
        scores = [{"id": "b", "p": 0.0}, {"id": "a", "p": 0.8}]
        score = outcomes.score_decisions(scores, data)
        self.assertEqual(score["sample"]["balanced_accuracy"], 1.0)
        for bad in [scores[:1], scores + scores, scores[:1] + [{"id": "a", "p": 1.1}]]:
            with self.assertRaises(ValueError):
                outcomes.score_decisions(bad, data)
