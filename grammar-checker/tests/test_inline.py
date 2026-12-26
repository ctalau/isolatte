import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checker.__main__ import request, stream
from checker.edits import apply
from checker.inline import Inline, difference, transpose
from study.target_edits import evaluate
from study.typing_replay import run


def fake(texts):
    return [s.replace("She have", "She has").replace("slop", "slope") for s in texts]


class InlineTests(unittest.TestCase):
    def setUp(self):
        mocked = patch("checker.inline.Hunspell")
        mocked.start().return_value._suggest.side_effect = {
            "wroks": "works",
            "reqeust": "request",
            "speeling": "sleeping",
        }.get
        self.addCleanup(mocked.stop)

    def test_fragment_cursor_and_cache(self):
        sent = []

        def predict(batch):
            sent.extend(batch)
            return fake(batch)

        c = Inline(predict=predict)
        self.assertEqual(c.check("She have no", typing=True), [])
        self.assertEqual(c.check("She have no pets.", typing=True, cursor=6), [])
        self.assertFalse(sent)
        t = "She have no pets. She have"
        self.assertEqual(apply(t, c.check(t, typing=True)), "She has no pets. She have")
        self.assertEqual(len(c.check(t + " a cat", typing=True)), 1)
        self.assertEqual(sent, ["She have no pets."])
        self.assertEqual(len(c.check(t + "\n", typing=True)), 2)
        self.assertEqual(c.correct(t), "She has no pets. She has")
        self.assertEqual(sent, ["She have no pets.", "She have"])
        with self.assertRaises(ValueError):
            c.check(t, cursor=len(t) + 1)

    def test_unicode_insertions_and_spacing(self):
        for before, after in [
            ("She have 🦊.", "She has a 🦊."),
            ("a 🙂 friend", "🙂 friend"),
            ("Hello!", "Well, hello!"),
            ("It is new.", "It is a new thing."),
            ("We\twrite often.", "We\twrote often."),
        ]:
            self.assertEqual(apply(before, list(difference(before, after))), after)
        c = Inline(predict=fake)
        self.assertEqual(
            c.correct("🙂 She have a pen.\n\tShe have two."),
            "🙂 She has a pen.\n\tShe has two.",
        )

    def test_limited_local_rules(self):
        c = Inline(predict=lambda batch: batch)
        self.assertTrue(transpose("reqeust", "request"))
        self.assertFalse(transpose("slopp", "slope"))
        self.assertEqual(
            c.correct("The API are ready. This wroks for the the LLMs."),
            "The API is ready. This works for the LLMs.",
        )
        self.assertEqual(
            c.correct("Try speeling and ChatGPT."), "Try speeling and ChatGPT."
        )

    def test_code_and_vocabulary(self):
        seen = []

        def predict(batch):
            seen.extend(batch)
            return [
                x.replace("LLM", "LIM")
                .replace("ChatGPT", "chat")
                .replace("slop", "slope")
                for x in batch
            ]

        c = Inline(predict=predict)
        fence = chr(96) * 3
        t = f"{fence}skip slop {fence}ChatGPT and LLM. Use `slop` with slop. See https://x.org/slop."
        self.assertEqual(c.correct(t), t.replace("with slop", "with slope"))
        self.assertNotIn("skip", "".join(seen))
        c.learn("slop")
        self.assertEqual(c.correct(t), t)
        self.assertEqual(len(seen), 3)

    def test_learn_and_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "words"
            path.write_text("LLM")
            c = Inline(predict=fake, dictionary=path)
            self.assertEqual(c.correct("slop."), "slope.")
            c.learn("slop")
            c.learn("Slop")
            self.assertEqual(path.read_text(), "LLM\nslop\n")
            self.assertEqual(Inline(predict=fake, dictionary=path).check("slop."), [])
            with self.assertRaises(ValueError):
                c.learn("two words")
            c.dictionary = path / "oops"
            with self.assertRaises(OSError):
                c.learn("another")
            self.assertNotIn("another", c.terms)

    def test_dismiss_this_occurrence(self):
        c = Inline(predict=fake)
        text = "She have it. She have it."
        a, b = request(c, {"text": text})["edits"]
        self.assertNotEqual(a["id"], b["id"])
        request(c, {"ignore": a["id"]})
        self.assertEqual(c.correct("Once. " + text), "Once. She have it. She has it.")
        self.assertEqual(c.correct("She have two."), "She has two.")
        self.assertEqual(Inline(predict=fake).correct(text), "She has it. She has it.")
        out = io.StringIO()
        stream(c, ['{"ignore":12}', '{"text":"She have it."}'], out)
        x, y = map(json.loads, out.getvalue().splitlines())
        self.assertIn("error", x)
        self.assertEqual(y["edits"], [])

    def test_reject_bad_response_and_limit_batch(self):
        bad = Inline(predict=lambda batch: [])
        with self.assertRaises(ValueError):
            bad.check("Something.")
        calls = []

        def predict(batch):
            calls.append(len(batch))
            return batch

        c = Inline(predict=predict)
        c.check("\n".join(f"It is number {i}." for i in range(25)))
        self.assertEqual(calls, [12, 12, 1])

    def test_replay_and_extra_edits(self):
        summary = run(
            [{"id": "a", "text": "She have it."}],
            {"a": "She has it."},
            {"a": "She has it."},
        )
        self.assertEqual(summary["dismissals_verified"], 1)
        self.assertEqual(summary["premature_sentence_submissions"], 0)
        row = {
            "error_id": "a",
            "corrupted": "She have it.",
            "text": "She has it.",
            "category": "agreement",
        }
        stats = evaluate([row], {"a": "She has it!"})
        self.assertEqual(
            (stats["target_repaired"], stats["other_token_changes"]), (1, 1)
        )


class LoopbackTests(unittest.TestCase):
    def test_local_service_and_client(self):
        from http.server import HTTPServer
        from threading import Thread

        from checker.inline import backend
        from study.serve import handler

        with HTTPServer(("127.0.0.1", 0), handler(fake)) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch(
                    "checker.inline.ENDPOINT",
                    f"http://127.0.0.1:{server.server_port}/probe",
                ):
                    self.assertEqual(backend(["She have 🙂."]), ["She has 🙂."])
            finally:
                server.shutdown()
                thread.join()
