"""Offline checks for the documentation diagnostic. Text fixtures are original."""

import json
import unittest
from collections import Counter

from study import editor_data as ed


class TestEditorData(unittest.TestCase):
    def test_extract_keeps_identifiers_and_protects_markup(self):
        text, masked = ed.extract(
            "The <code><span>function</span></code> is an example of a <em>name</em> in this module."
        )
        self.assertEqual(text, "The function is an example of a name in this module.")
        self.assertEqual(len(masked), len(text))
        self.assertNotIn("name", masked)
        self.assertNotIn("function", masked)
        self.assertEqual(
            ed.extract(
                "The function is a <code>valid_name()</code> with a unique identifying key."
            )[0],
            "The function is a valid_name() with a unique identifying key.",
        )

    def test_excludes_fragments_and_multiple_sentences(self):
        self.assertIsNone(
            ed.extract("A generator that is repeatedly called on the same thread.")
        )
        self.assertIsNone(
            ed.extract("A byte is a unit. The function can read one at a time.")
        )
        self.assertIsNone(
            ed.extract(
                'The <img src="pic"> link is available to every registered developer.'
            )
        )

    def test_rules(self):
        examples = [
            ("This is ready.", "agreement", "This are ready."),
            ("We can pass it.", "modal", "We can passes it."),
            ("To specify a file.", "infinitive", "To specifies a file."),
            ("An answer.", "article", "A answer."),
            ("A file.", "spelling", "A fiel."),
            ("Use the token.", "repetition", "Use the the token."),
        ]
        for text, category, new in examples:
            self.assertIn(
                new,
                [
                    text[:a] + replacement + text[b:]
                    for c, a, b, replacement in ed.mistakes(text)
                    if c == category
                ],
            )
        for text in ("a user", "an hour", "a one-time password", "a European team"):
            self.assertFalse(any(c == "article" for c, *_ in ed.mistakes(text)))

    @unittest.skipUnless(
        (ed.CACHE / f"{ed.ROOT}.zip").exists(), "Export editor data first"
    )
    def test_frozen_release(self):
        rows = list(ed.sources())
        clean, pairs = ed.sample(rows)
        self.assertEqual(ed.sample(list(reversed(rows))), (clean, pairs))
        self.assertEqual(
            Counter(x["category"] for x in pairs), {c: 60 for c in ed.CATEGORIES}
        )
        self.assertEqual(len(clean), 300)
        self.assertTrue(
            {r.page for r in clean}.isdisjoint(x["id"].split("#")[0] for x in pairs)
        )
        blind = ed.blind_inputs(clean, pairs)
        self.assertEqual(len(blind), 1020)
        self.assertTrue(all(set(x) == {"id", "text"} for x in blind))
        self.assertEqual(
            ed.digest("".join(json.dumps(x) + "\n" for x in blind)), ed.BLIND_SHA
        )
        index = {x["id"]: x["text"] for x in blind}
        by_source = {r.id: r for r in rows}
        for pair in pairs:
            row = by_source[pair["id"]]
            self.assertEqual(index[pair["source_id"]], row.text)
            self.assertEqual(index[pair["error_id"]], pair["corrupted"])
            valid = [
                row.text[:a] + repl + row.text[b:]
                for c, a, b, repl in ed.mistakes(row.masked)
                if c == pair["category"] and "@" not in row.masked[a:b]
            ]
            self.assertIn(pair["corrupted"], valid)
