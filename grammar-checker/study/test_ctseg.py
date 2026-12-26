"""Offline checks for the CTSEG research adapter. All examples here are synthetic."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from bench.data.fetch import CACHE
from bench.run import load_predictions
from study.ctseg import archive_bytes, inputs, macro_m2, paired_results, parse_pair


def example():
    return parse_pair(
        "S We needs pen .\n"
        "A 1 2|||R:VERB|||need|||REQUIRED|||-NONE-|||0\n"
        "A 2 2|||M:DET|||a|||REQUIRED|||-NONE-|||0\n"
        "A 1 2|||R:VERB|||need|||REQUIRED|||-NONE-|||1\n"
        "A 2 3|||R:NOUN|||pens|||REQUIRED|||-NONE-|||1",
        1,
        "A1",
        0,
    )


class TestCTSEG(unittest.TestCase):
    def test_blind_inputs_and_separate_alternatives(self):
        row = example()
        self.assertEqual(row.refs, ("We need a pen.", "We need pens."))
        blind = list(map(json.loads, inputs([row]).splitlines()))
        self.assertEqual(len(blind), 2)
        for record in blind:
            self.assertEqual(set(record), {"id", "text"})
        self.assertCountEqual([r["text"] for r in blind], [row.source, row.refs[0]])
        with self.assertRaises(ValueError):
            inputs([row, row])

    def test_pair_only_succeeds_when_control_is_preserved(self):
        row = example()
        preds = {row.uid("source"): row.refs[1], row.uid("control"): row.refs[0]}
        self.assertEqual(
            paired_results([row], preds)["all"]["exact_and_control_preserved"], 1
        )
        preds[row.uid("control")] = row.refs[1]
        scores = paired_results([row], preds)["all"]
        self.assertEqual(scores["control_changed"], 1)
        self.assertEqual(scores["exact"], 1)
        self.assertEqual(scores["exact_and_control_preserved"], 0)
        preds[row.uid("source")] = "We need a pens."
        self.assertEqual(paired_results([row], preds)["all"]["exact"], 0)

    def test_missing_extra_duplicate_and_corrupt_data(self):
        row = example()
        with self.assertRaises(ValueError):
            paired_results([row], {row.uid("source"): row.source})
        with self.assertRaises(ValueError):
            paired_results(
                [row],
                {
                    row.uid("source"): row.source,
                    row.uid("control"): row.refs[0],
                    "extra": "",
                },
            )
        with TemporaryDirectory() as path:
            tmp = Path(path) / "invalid"
            tmp.write_text('{"id":"x","corrected":"a"}\n' * 2)
            with self.assertRaises(ValueError):
                load_predictions(tmp)
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                archive_bytes(tmp)

    def test_invalid_span_and_overlap_are_rejected(self):
        edit = "A 0 1|||R:VERB|||We|||REQUIRED|||-NONE-|||0"
        for changes in (edit + "\n" + edit, edit.replace("0 1", "0 9")):
            with self.assertRaises(ValueError):
                parse_pair("S Us walk .\n" + changes, 1, "B1", 0)

    @unittest.skipUnless(
        all((CACHE / filename).exists() for filename in ("levenshtein.py", "util.py")),
        "Run the M² scorer once before the offline integration test",
    )
    def test_macro_m2_averages_item_scores(self):
        case = "S He swim .\nA 1 2|||R:VERB|||swims|||REQUIRED|||-NONE-|||0"
        a, b = [
            parse_pair(case, key, level, 0) for key, level in [(1, "A1"), (2, "B2")]
        ]
        scores = macro_m2(
            [a, b], {a.uid("source"): a.refs[0], b.uid("source"): b.source}
        )
        self.assertEqual(scores["by_level"]["B2"]["f05"], 0)
        self.assertEqual(scores["by_level"]["A1"]["f05"], 1)
        self.assertEqual(
            scores["all"], {"items": 2, "precision": 1, "recall": 0.5, "f05": 0.5}
        )
