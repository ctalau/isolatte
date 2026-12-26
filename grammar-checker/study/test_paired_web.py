"""Offline checks for the paired website comparison. No public text required."""

import itertools
import json
import unittest
from pathlib import Path

import numpy as np

from study.paired_web import (
    CONTROLS,
    ENDPOINTS,
    OUT,
    ROOT,
    cluster,
    exact_p,
    holm,
    ratios,
    render,
    resample,
)


class PairedWeb(unittest.TestCase):
    def test_exact_randomization_matches_enumeration(self):
        for d in ([], [0], [1, -1], [1, 0, 3, -1, 2, 1], [2, 2, 1], [-3, 5, 1, 1]):
            tails = sum(
                abs(sum(a * b for a, b in zip(d, signs, strict=True))) >= abs(sum(d))
                for signs in itertools.product((-1, 1), repeat=len(d))
            )
            self.assertEqual(exact_p(d), tails / (2 ** len(d)))
        self.assertEqual(exact_p([1] * 1000), 2.0**-999)

    def test_holm_returns_original_order_and_is_monotone(self):
        np.testing.assert_allclose(
            holm([0.025, 0.009, 0.02, 1]), [0.06, 0.036, 0.06, 1]
        )

    def test_ratios_use_sampled_denominators(self):
        # Both hypothetical engines repair half the gold and alter one control per 100 words.
        d = np.array([[2, 100, 1, 1, 1, 1], [4, 300, 2, 3, 2, 3]])
        point, samples = resample(d, replicates=150)
        np.testing.assert_allclose(point, [[50, 10], [50, 10]])
        np.testing.assert_array_equal(samples, np.broadcast_to(point, samples.shape))
        with self.assertRaises(ValueError):
            ratios(np.array([1, 0, 1, 0]))

    def test_pairing_preserves_the_same_draw(self):
        self.assertEqual(cluster("Ｆｏｏ   BaR"), cluster("foo bar"))
        d = np.array([[1, 7, 0, 0, 0, 0], [3, 20, 2, 1, 2, 1]])
        _, samples = resample(d, replicates=512)
        self.assertGreater(np.ptp(samples[:, 0, 0]), 0)
        np.testing.assert_array_equal(samples[:, 0], samples[:, 1])
        np.testing.assert_array_equal(resample(d[::-1], replicates=512)[1], samples)

    def test_published_counts_match_full_scorers_and_render(self):
        r = json.loads(OUT.read_text())
        self.assertEqual(render(r), (ROOT / "PairedWeb.md").read_text())
        self.assertEqual(
            (r["sentences"], r["agreed"], r["controls"], r["control_words"]),
            (6845, 803, 4335, 74735),
        )
        for name, stats in r["systems"].items():
            path = (
                Path(f"results/standard-{name}-full.json")
                if name in CONTROLS and name != "lt-inline"
                else ROOT / f"results/{name}.json"
            )
            independent = json.loads(path.read_text())
            self.assertEqual(
                stats["matched"], independent["cweb_full"]["consensus"]["matched"]
            )
            if name in CONTROLS or name == "web":
                self.assertEqual(
                    r["predictions_sha256"][name], independent["predictions_sha256"]
                )
            if name not in CONTROLS or name == "lt-inline":
                self.assertEqual(
                    stats["changed"], independent["web"]["clean_changed"]["count"]
                )
        for comparison in r["comparisons"]:
            first, second = [r["systems"][comparison[x]] for x in ("first", "second")]
            for key, base in zip(ENDPOINTS, ("matched", "changed"), strict=True):
                test = comparison[key]
                self.assertEqual(test["first_only"] + test["both"], first[base])
                self.assertEqual(test["second_only"] + test["both"], second[base])
                self.assertAlmostEqual(
                    test["value"],
                    first[key]["value"] - second[key]["value"],
                    delta=0.00002,
                )
                self.assertTrue(0 <= test["p"] <= test["holm_p"] <= 1)
