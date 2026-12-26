"""Checks that the marked academic targets and aggregate counts agree."""

import json
import unittest
from collections import Counter

from checker.inline import difference
from study.deckert import INPUT, KEY, align, checksum, digest, metrics, paragraphs
from study.deckert_input import INPUT_SHA256
from study.tables import get


class DeckertTest(unittest.TestCase):
    def test_offsets(self):
        source = "The question how is open."
        corrected = "The question of how is open!"
        targets = [["GR8", 4, 16, [digest("question of how")]]]
        found, extra = align(source, list(difference(source, corrected)), targets)
        self.assertTrue(found["GR8"][0])
        self.assertEqual(len(extra), 1)
        wrong, _ = align(
            source, list(difference(source, "The question why is open.")), targets
        )
        self.assertFalse(wrong["GR8"][0])

    def test_key_coverage(self):
        groups = Counter()
        keys = json.loads(KEY.read_text())
        self.assertEqual(len(keys), 28)
        for pid, records in keys.items():
            previous = -1
            for code, a, b, answers in records:
                self.assertTrue(previous <= a < b)
                previous = b
                groups[(pid.rsplit("-", 1)[0], code[:2])] += 1
                self.assertTrue(answers)
        self.assertEqual(len(groups), 30)
        self.assertEqual(set(groups.values()), {10})

    @unittest.skipUnless(INPUT.exists(), "Run python -m study.deckert_input")
    def test_paragraph_alignment(self):
        keys = json.loads(KEY.read_text())
        for pid, text in paragraphs().items():
            for code, a, b, answers in keys[pid]:
                self.assertLessEqual(b, len(text))
                self.assertNotIn(digest(text[a:b]), answers)

    def test_aggregate(self):
        report = get("deckert")
        self.assertEqual(report["key_sha256"], checksum(KEY))
        self.assertEqual(report["input_sha256"], INPUT_SHA256)
        positions = json.loads(KEY.read_text())
        for stats in report["systems"].values():
            self.assertEqual(len(stats["by_text"]), 6)
            self.assertEqual(sum(stats["by_category"].values()), stats["matched"])
            self.assertEqual(metrics(stats["by_text"]), stats)
            for block, data in stats["by_text"].items():
                permitted = {
                    r[0]
                    for pid, items in positions.items()
                    for r in items
                    if pid.startswith(block + "-")
                }
                detected = data["accepted"] + data["other"]
                self.assertTrue(set(detected) <= permitted)
                self.assertEqual(len(set(detected)), data["detected"])
                self.assertEqual(data["missed"] + data["detected"], 50)
