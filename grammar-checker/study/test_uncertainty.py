"""Small, synthetic paired-bootstrap checks without network access."""

import unittest

import numpy as np

from study.uncertainty import summarize


class TestUncertainty(unittest.TestCase):
    def test_constant_effects_and_partial_batch(self):
        deltas = np.array([[[3, -6], [0, 0]]] * 263, dtype=np.int8)
        effect, ci = summarize(deltas, size=6, replicates=257)
        np.testing.assert_array_equal(effect, [[50, -100], [0, 0]])
        np.testing.assert_array_equal(ci, [effect, effect])

    def test_clusters_are_resampled_whole_and_paired(self):
        # Two opposed clusters. A resample selects AA, AB, BA or BB.
        deltas = np.array([[[6, -6], [-6, 6]], [[-6, 6], [6, -6]]], dtype=np.int8)
        effect, ci = summarize(deltas, size=6, replicates=256)
        np.testing.assert_array_equal(effect, np.zeros((2, 2)))
        np.testing.assert_array_equal(ci[0], np.full((2, 2), -100))
        np.testing.assert_array_equal(ci[1], np.full((2, 2), 100))

    def test_seed_and_reversed_contrast(self):
        a = np.arange(6, dtype=np.int8)
        deltas = np.stack((a, -a), axis=1)[:, :, None]
        first = summarize(deltas, size=6, replicates=257)
        second = summarize(deltas, size=6, replicates=257)
        for actual, expected in zip(first, second, strict=True):
            np.testing.assert_array_equal(actual, expected)
        effect, ci = first
        self.assertAlmostEqual(effect[0, 0], -effect[1, 0])
        np.testing.assert_array_equal(ci[:, 0], -ci[::-1, 1])
