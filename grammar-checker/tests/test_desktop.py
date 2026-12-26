"""Run GUI tests under a virtual display, e.g. xvfb-run -a python -m unittest discover -s tests."""

import unittest
from threading import Event, get_ident
from time import monotonic, sleep

try:
    import tkinter as tk
except ImportError as exc:
    raise unittest.SkipTest("The optional desktop demo needs Tk") from exc

from checker.desktop import Editor, word_at


class Fake:
    def __init__(self):
        self.threads = {get_ident()}
        self.calls = []
        self.words = []
        self.gate = Event()
        self.gate.set()

    def check(self, text, *, typing=False):
        self.threads.add(get_ident())
        self.calls.append(text)
        self.gate.wait(2)
        if text == "fail":
            raise ValueError("Check error")
        if typing and text.endswith("bad"):
            text = text[:-3]
        return [
            {"start": i, "end": i + 3, "replacement": "good", "message": "Try this", "rule": "test"}
            for i in range(len(text))
            if text.startswith("bad", i) and "bad" not in self.words
        ]

    def learn(self, word):
        self.threads.add(get_ident())
        if word == "readonly":
            raise OSError("Read-only dictionary")
        self.words.append(word)


class WordTests(unittest.TestCase):
    def test_domain_word(self):
        for cursor in (2, 4, 9):
            self.assertEqual(word_at("😀 ChatGPT, LLM.", cursor), "ChatGPT")
        self.assertEqual(word_at("more slop", 9), "slop")
        self.assertEqual(word_at("...", 1), "")


class DesktopTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        self.root.withdraw()
        self.app = Editor(self.root, Fake)
        self.app.debounce_ms = 100
        self.app.settle_ms = 250
        self.addCleanup(self.app.close)
        self.wait(lambda: self.app.checker is not None)
        self.fake = self.app.checker
        self.addCleanup(self.fake.gate.set)

    def wait(self, condition):
        until = monotonic() + 3
        while monotonic() < until:
            self.root.update()
            if condition():
                return
            sleep(0.005)
        self.fail(f"Timed out with status {self.app.status['text']}")

    def test_debounce_unicode_accept_and_undo(self):
        app = self.app
        app.text.insert("1.0", "🙂 bad\n")
        self.root.update()
        app.text.insert("end", "🫖 bad")
        self.wait(lambda: len(app.issues) == 1)
        self.assertEqual(len(self.fake.calls), 1)
        self.wait(lambda: len(app.issues) == 2)
        self.assertEqual(len(self.fake.calls), 2)
        self.assertEqual(app.content(), "🙂 bad\n🫖 bad")
        self.assertEqual(len(app.text.tag_ranges("issue")), 4)
        app.next.invoke()
        app.accept_button.invoke()
        self.assertEqual(app.content(), "🙂 bad\n🫖 good")
        self.wait(lambda: len(app.issues) == 1)
        app.text.edit_undo()
        self.assertEqual(app.content(), "🙂 bad\n🫖 bad")

    def test_pending_result_never_overwrites_newer_input(self):
        app = self.app
        self.fake.gate.clear()
        app.text.insert("1.0", "bad")
        self.wait(lambda: self.fake.calls)
        app.text.replace("1.0", "end-1c", "ok")
        self.root.update()
        self.fake.gate.set()
        self.wait(lambda: app.suggestion["text"] == "No suggestions")
        self.assertEqual(self.fake.calls, ["bad", "ok"])
        self.assertFalse(app.text.tag_ranges("issue"))

    def test_learn_and_errors(self):
        app = self.app
        app.text.insert("1.0", "fail")
        self.wait(lambda: app.notice["text"] == "Check error")
        app.text.replace("1.0", "end-1c", "bad readonly")
        self.wait(lambda: app.issues)
        app.text.mark_set("insert", "end-1c")
        app.add.invoke()
        self.wait(lambda: app.notice["text"] == "Read-only dictionary")
        app.text.tag_add("sel", "1.0", "1.3")
        app.add.invoke()
        self.wait(lambda: app.suggestion["text"] == "No suggestions")
        self.assertEqual(self.fake.words, ["bad"])
        self.assertEqual(len(self.fake.threads), 1)
        self.assertNotIn(get_ident(), self.fake.threads)
        self.assertEqual(app.content(), "bad readonly")


class InlineDesktopTests(unittest.TestCase):
    wait = DesktopTests.wait

    def test_idle_ignore_manual_undo_and_self_hosted_label(self):
        from unittest.mock import patch

        from checker.inline import Inline

        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        self.root.withdraw()
        spell = patch("checker.inline.Hunspell")
        spell.start().return_value._suggest.return_value = None
        self.addCleanup(spell.stop)
        sent = []

        def predict(batch):
            sent.extend(batch)
            return [s.replace("She have", "She has") for s in batch]

        app = self.app = Editor(self.root, lambda: Inline(predict=predict), inline=True)
        self.addCleanup(app.close)
        app.debounce_ms = 25
        self.wait(lambda: app.checker is not None)
        self.assertIn("Self-hosted", app.status["text"])
        app.text.insert("1.0", "She have a key. She have")
        self.wait(lambda: len(app.issues) == 1)
        self.assertEqual(sent, ["She have a key."])
        app.dismiss.invoke()
        self.assertFalse(app.issues)
        app.text.insert("end", " a pen")
        self.wait(lambda: app.job is not None and app.job.done() and app.checked == app.content())
        self.assertEqual(sent, ["She have a key."])
        app.now.invoke()
        self.wait(lambda: len(app.issues) == 1)
        self.assertEqual(sent[-1], "She have a pen")
        app.accept_button.invoke()
        self.assertEqual(app.content(), "She have a key. She has a pen")
        app.text.edit_undo()
        self.assertEqual(app.content(), "She have a key. She have a pen")
