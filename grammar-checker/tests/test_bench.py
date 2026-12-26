import unittest

from bench.run import count, latency, summary


class Scores(unittest.TestCase):
    def test_one_annotation(self):
        row = {"text": "I buy books.", "refs": ["I bought books.", "I buy magazines."]}
        scores = count(row, "I bought magazines.")
        self.assertEqual(scores["tp"], 0)
        scores = count(row, "I bought books.")
        self.assertEqual(summary(scores)["f05"], 1.0)
        self.assertEqual(scores["fixed"], 1)

    def test_mixed_and_clean(self):
        s = "It is fine."
        mixed = count({"text": s, "refs": [s, "It's fine."]}, s)
        self.assertEqual(mixed["mixed"], 1)
        self.assertIsNone(summary(mixed)["false_alarm"])
        clean = count({"text": s, "refs": [s, s]}, "It is  fine.")
        self.assertEqual(summary(clean)["false_alarm"], 1.0)
        self.assertEqual(clean["fp"], 0)
        self.assertEqual(latency([2.0, 1.0, 3.0])["p95_ms"], 3.0)
