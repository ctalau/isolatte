"""Diagnostics for the technical vocabulary experiment."""

import unittest
from ctypes.util import find_library

from baselines.office import CACHE, DICTIONARY, Hunspell
from bench.vocabulary import compare, predict, teach


class VocabularyTests(unittest.TestCase):
    def test_scoring_requires_correct_neighbors(self):
        rows = [
            {
                "id": "a",
                "text": "ChatGPT has a mesage.",
                "refs": ["ChatGPT has a message."],
            },
            {"id": "b", "text": "An LLM.", "refs": ["An LLM."]},
            {"id": "c", "text": "A slope.", "refs": ["A slope."]},
        ]
        before = {"a": "Chatting has a message.", "b": "An LL.", "c": "A slope."}
        after = {"a": "ChatGPT has a message.", "b": "An LLM.", "c": "A slop."}
        scores = compare(rows, before, after)
        self.assertEqual(scores["before"]["with_terms"]["fixed_exactly"], 0)
        self.assertEqual(scores["after"]["with_terms"]["fixed_exactly"], 1)
        self.assertEqual(scores["after"]["with_terms"]["clean_changed"], 0)
        self.assertEqual(scores["after"]["all"]["clean_changed"], 1)
        self.assertEqual(scores["changed_without_terms"], ["c"])

    @unittest.skipUnless(
        find_library("hunspell-1.7") and all((CACHE / f).is_file() for f in DICTIONARY),
        "Set up Hunspell first",
    )
    def test_instance_only(self):
        sample = [{"id": "a", "text": "ChatGPT has a mesage."}]
        control = Hunspell()
        taught = Hunspell()
        expected = "ChatGPT has a message."
        before = predict(control, sample)
        self.assertNotEqual(before["a"], expected)
        teach(taught)
        self.assertEqual(predict(taught, sample)["a"], expected)
        self.assertEqual(predict(control, sample), before)
