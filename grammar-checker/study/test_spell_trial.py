import unittest

from checker.edits import apply
from study.spell_trial import combine
from study.tables import get


class Spelling(unittest.TestCase):
    def test_priority(self):
        text = "She wrtes here."
        hun = {"start": 4, "end": 9, "replacement": "rites"}
        ctx = dict(hun, replacement="writes")

        def result(mode):
            return apply(
                text,
                combine(text, "She wrote here.", {"raw": [hun], "ctx": [ctx]}, mode),
            )

        self.assertEqual(result("base"), "She wrote here.")
        self.assertEqual(result("raw"), "She rites here.")
        self.assertEqual(result("hybrid"), "She writes here.")

    def test_controls(self):
        report = get("spell-trial")
        for mode in ("base", "ctx", "hybrid", "raw", "flash", "critic"):
            data = report[mode]
            self.assertEqual(
                data["sahu"],
                176 + data["vs_base"]["first_only"] - data["vs_base"]["second_only"],
            )
            self.assertEqual(
                data["sahu"],
                sum(n for k, n in data["categories"].items() if k.endswith("Error")),
            )
            for k in ("sample", "full"):
                if k in data:
                    self.assertEqual(
                        data[k]["changed"],
                        report["base"][k]["changed"]
                        + data[k]["added"]
                        - data[k]["removed"],
                    )
            ct = data["ctseg"]
            self.assertEqual(ct["pairs"], 263)
            self.assertLessEqual(
                ct["exact_and_control_preserved"],
                min(ct["exact"], 263 - ct["control_changed"]),
            )
            self.assertEqual(
                data["deckert"]["matched"], sum(data["deckert"]["by_category"].values())
            )

    def test_timing(self):
        result = get("spell-trial")
        for label in ("paragraph", "sentence"):
            self.assertGreater(
                result["critic"][label]["usd"], result["flash"][label]["usd"]
            )
            self.assertGreater(
                result["live"][label]["total_ms"]["p50"],
                result["live"][label]["first_ms"]["p50"],
            )
