"""Offline checks for the Sahu et al. replication."""

import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from study.sahu_data import PRODUCTS, WORKBOOK, alternatives, download, examples


class TestSahu(unittest.TestCase):
    def test_literal_slashes_and_whitespace(self):
        self.assertEqual(
            alternatives("Costs $650/month./Costs ten/month."),
            ["Costs $650/month.", "Costs ten/month."],
        )
        self.assertEqual(
            alternatives("A and/or B. / C b/w D. / "), ["A and/or B.", "C b/w D."]
        )
        self.assertEqual(
            alternatives("Line\n break. / Extra\u00a0 space."),
            ["Line break.", "Extra space."],
        )

    def test_corrupt_workbook(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "corrupt.xlsx"
            path.write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "checksum"):
                download(path)

    @unittest.skipUnless(
        WORKBOOK.is_file(), "Run python -m study.sahu_data export first"
    )
    def test_published_workbook(self):
        rows = examples(download())
        self.assertEqual(
            [r["id"] for r in rows], [f"sahu-{i:03d}" for i in range(1, 501)]
        )
        self.assertEqual(
            Counter(len(r["refs"]) for r in rows), {1: 451, 2: 36, 3: 11, 4: 1, 5: 1}
        )
        self.assertEqual(len({r["text"] for r in rows}), 499)
        self.assertEqual(rows[77]["text"], rows[78]["text"])
        self.assertEqual(
            [r["id"] for r in rows if r["text"] in r["refs"]], ["sahu-469"]
        )
        self.assertEqual(
            [sum(r["products"][k] for r in rows) for k in PRODUCTS],
            [222, 173, 193, 180, 144],
        )
        self.assertEqual(
            [
                sum(r["products"][k] for r in rows if r["category"] == "Syntax Error")
                for k in PRODUCTS
            ],
            [69, 47, 36, 44, 25],
        )
