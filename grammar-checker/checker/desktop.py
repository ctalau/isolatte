"""Small English editor, offline by default. Run with python -m checker.desktop after model setup."""

import re
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import font, ttk


def make_checker(mode="desktop"):
    from . import Checker

    path = Path.home() / ".isolatte-words.txt"
    if mode == "inline":
        from .inline import Inline

        return Inline(dictionary=path)
    return Checker(dictionary=path, mode=mode)


def word_at(text, cursor):
    for match in re.finditer(r"\w+(?:[-.'’]\w+)*", text):
        if match.start() <= cursor <= match.end():
            return match.group()
    return ""


def index(offset):
    # Relative character counts work on Tk 8.6 and 9, including after emoji.
    return f"1.0 + {offset} chars"


class Editor:
    debounce_ms = 75
    settle_ms = 525  # 600 ms total idle before checking an unfinished final word.
    hint = "Select a word or place the caret in it to add it to your dictionary."

    def __init__(self, root, factory=make_checker, *, inline=False):
        self.inline = inline
        self.service = "Self-hosted" if inline else "Offline"
        if inline:
            self.debounce_ms = 250
            self.hint = "Self-hosted  ·  Checks finished sentences. Choose Check now for a fragment."
        self.root = root
        self.checker = self.timer = self.job = None
        self.issues = []
        self.checked = ""
        self.pool = ThreadPoolExecutor(max_workers=1)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.title("Isolatte   |   English editor")
        root.geometry("800x560")
        root.minsize(630, 400)
        root.configure(bg="#edf1f0", padx=20, pady=16)
        family = font.nametofont("TkDefaultFont").actual("family")

        bar = tk.Frame(root, bg=root["bg"])
        bar.pack(fill="x", pady=(0, 12))
        tk.Label(bar, text="Isolatte", font=(family, 17, "bold"), fg="#173d39", bg=root["bg"]).pack(
            side="left"
        )
        self.status = tk.Label(bar, text="Loading checker...", bg=root["bg"], fg="#346759")
        self.status.pack(side="left", padx=14)
        self.add = ttk.Button(bar, text="Add word", command=self.learn, state="disabled")
        self.add.pack(side="right")
        if inline:
            self.now = ttk.Button(bar, text="Check now", command=self.manual, state="disabled")
            self.now.pack(side="right", padx=8)

        page = tk.Frame(root, bg="white")
        page.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(page)
        scroll.pack(side="right", fill="y")
        self.text = tk.Text(
            page,
            wrap="word",
            undo=True,
            font=(family, 14),
            height=1,
            width=1,
            yscrollcommand=scroll.set,
            bg="white",
            fg="#1c2b2b",
            insertbackground="#145349",
            padx=20,
            pady=18,
            relief="flat",
            highlightthickness=0,
            spacing1=3,
            spacing3=3,
        )
        self.text.pack(fill="both", expand=True)
        scroll.config(command=self.text.yview)
        self.text.tag_configure("issue", underline=True, underlinefg="#b94030")
        self.text.tag_configure("active", background="#ffe7cc")
        self.text.bind("<<Modified>>", self.changed)
        self.text.bind("<ButtonRelease-1>", self.clicked)
        self.text.bind("<Control-Return>", self.accept)
        self.text.focus_set()

        panel = tk.Frame(root, bg="#f8faf9", padx=12, pady=10)
        panel.pack(fill="x")
        self.accept_button = ttk.Button(panel, text="Accept", command=self.accept)
        self.accept_button.pack(side="right", padx=(8, 0))
        self.next = ttk.Button(panel, text="Next", command=lambda: self.show(1))
        self.next.pack(side="right")
        if inline:
            self.dismiss = ttk.Button(panel, text="Ignore", command=self.ignore)
            self.dismiss.pack(side="right", padx=8)
        self.suggestion = tk.Label(
            panel, anchor="w", bg=panel["bg"], fg="#173d39", font=(family, 11, "bold")
        )
        self.suggestion.pack(fill="x")
        self.detail = tk.Label(panel, anchor="w", bg=panel["bg"], fg="#445753")
        self.detail.pack(fill="x")
        self.notice = tk.Label(root, bg=root["bg"], fg="#465e5a", anchor="w", text=self.hint)
        self.notice.pack(fill="x", pady=(9, 0))
        self.clear()
        self.watch(self.pool.submit(factory), self.ready)

    def close(self):
        # Let any pending dictionary write finish before Python exits.
        self.clear()
        self.pool.shutdown(wait=False)
        self.root.destroy()

    def watch(self, future, success, *, check=False):
        # Poll on Tk's thread. Only the single worker touches the model or dictionary.
        if check and future is not self.job:
            return
        if not future.done():
            self.root.after(25, lambda: self.watch(future, success, check=check))
            return
        try:
            result = future.result()
        except Exception as exc:  # noqa: BLE001 - display failures crossing the worker boundary.
            self.status.config(text="Check failed" if check else "Unable to finish")
            self.notice.config(fg="#a23429", text=str(exc) or type(exc).__name__)
            if self.checker and not check:
                self.clear()
                self.ready(self.checker)
            return
        success(result)

    def ready(self, checker):
        self.checker = checker
        self.add.config(state="normal")
        if self.inline:
            self.now.config(state="normal")
        self.request(typing=self.inline)

    def manual(self):
        self.clear()
        self.request()

    def ignore(self):
        if not self.issues or self.content() != self.checked:
            return
        issue = self.issues[self.current]
        self.pool.submit(self.checker.ignore, issue["id"])
        # The single worker serializes this dismissal before subsequent checks.
        self.display([item for item in self.issues if item["id"] != issue["id"]])
        self.text.focus_set()

    def content(self):
        return self.text.get("1.0", "end-1c")

    def clear(self, *, retain=False):
        if self.timer:
            self.root.after_cancel(self.timer)
            self.timer = None
        if self.job:
            self.job.cancel()
            self.job = None
        if retain:
            return
        self.clear_marks()
        empty = self.text.compare("1.0", "==", "end-1c")
        self.suggestion.config(text="Write or paste English text above." if empty else "")
        self.detail.config(text='Try "She have a new idea."' if empty else "")

    def clear_marks(self):
        self.issues = []
        for tag in ("active", "issue"):
            self.text.tag_remove(tag, "1.0", "end")
        self.accept_button.config(state="disabled")
        self.next.config(state="disabled")
        if self.inline:
            self.dismiss.config(state="disabled")

    def changed(self, _event=None):
        if not self.text.edit_modified():
            return
        self.text.edit_modified(False)
        # Keep valid marks visible when writing the following sentence.
        retain = False
        if self.inline and self.issues:
            prefix = self.checked[: self.issues[-1]["end"]]
            match = re.search(r'[.!?]["”]*\s+|\n', self.checked[len(prefix):] + " ")
            if match:
                end = len(prefix) + match.end() - 1
                current = self.content()
                retain = current.startswith(self.checked[:end]) and current[end:end+1].isspace()
        self.clear(retain=retain)
        if self.checker:
            self.notice.config(text=self.hint, fg="#465e5a")
            self.status.config(text="Editing...")
            self.timer = self.root.after(self.debounce_ms, self.request, True)

    def request(self, typing=False):
        self.timer = None
        self.checked = self.content()
        if not self.checked:
            self.status.config(text=f"Ready   |   {self.service}")
            return
        # Avoid flashing spelling errors on a word that is still being typed.
        if not self.inline:
            typing = (
                typing and self.checked[-1].isalnum() and self.text.compare("insert", "==", "end-1c")
            )
            if typing:
                self.timer = self.root.after(self.settle_ms, self.request)
        self.pending_fragment = typing and self.inline
        self.status.config(text="Checking...")
        options = {"typing": typing}
        if self.inline and typing:
            options["cursor"] = len(self.text.get("1.0", "insert"))
        self.job = self.pool.submit(self.checker.check, self.checked, **options)
        self.watch(self.job, self.display, check=True)

    @staticmethod
    def span(issue):
        a, b = issue["start"], issue["end"]
        # Give an insertion a clickable mark without changing the actual edit.
        if a == b:
            a, b = (a - 1, a) if a else (0, 1)
        return index(a), index(b)

    def display(self, issues):
        if self.checked != self.content():
            return
        unchanged = self.issues == issues
        if not unchanged:
            self.clear_marks()
        self.issues = issues
        if not issues:
            self.status.config(text="Ready   |   Self-hosted" if self.inline else "Checked   |   Offline")
            label = "No suggestions for completed sentences" if self.pending_fragment else "No suggestions"
            self.suggestion.config(text=label)
            self.detail.config(text="")
            return
        self.status.config(text=f"{len(issues)} suggestion" + ("s" if len(issues) != 1 else ""))
        if unchanged:
            return
        for issue in issues:
            self.text.tag_add("issue", *self.span(issue))
        if self.inline:
            self.dismiss.config(state="normal")
        self.accept_button.config(state="normal")
        self.next.config(state="normal" if len(issues) > 1 else "disabled")
        self.current = 0
        self.show()

    def show(self, step=0):
        self.current = (self.current + step) % len(self.issues)
        issue = self.issues[self.current]
        start, end = self.span(issue)
        self.text.tag_remove("active", "1.0", "end")
        self.text.tag_add("active", start, end)
        if step:
            self.text.see(start)
        before = self.checked[issue["start"] : issue["end"]]
        after = issue["replacement"]
        label = f'Replace "{before}" with "{after}"'
        if not before or not after:
            label = f'Insert "{after}"' if after else f'Remove "{before}"'
        self.suggestion.config(text=f"{self.current + 1} / {len(self.issues)}    {label}")
        self.detail.config(text=issue["message"].replace("“", '"').replace("”", '"'))

    def clicked(self, event):
        where = f"@{event.x},{event.y}"
        for i, issue in enumerate(self.issues):
            a, b = self.span(issue)
            if self.text.compare(a, "<=", where) and self.text.compare(where, "<", b):
                self.current = i
                self.show()
                break

    def accept(self, _event=None):
        if self.issues and self.checked == self.content():
            issue = self.issues[self.current]
            self.text.edit_separator()
            self.text.replace(index(issue["start"]), index(issue["end"]), issue["replacement"])
            self.text.edit_separator()
            self.text.focus_set()
        return "break"

    def learn(self):
        if self.text.tag_ranges("sel"):
            word = self.text.get("sel.first", "sel.last").strip()
        else:
            word = word_at(self.content(), len(self.text.get("1.0", "insert")))
        if not word or len(word.split()) != 1:
            self.notice.config(text="Select a single word to add.", fg="#a23429")
            return
        self.clear()
        self.add.config(state="disabled")
        self.status.config(text="Saving word...")

        def learned(_result):
            self.notice.config(text=f'Added "{word}" to your dictionary.', fg="#346759")
            self.clear()
            self.ready(self.checker)

        self.watch(self.pool.submit(self.checker.learn, word), learned)


def main(mode="desktop"):
    root = tk.Tk()
    Editor(root, lambda: make_checker(mode), inline=mode == "inline")
    if mode == "inline":
        root.title("Isolatte   |   Inline   |   Self-hosted research preview")
    elif mode != "desktop":
        root.title(f"Isolatte   |   {mode.title()}   |   Non-commercial")
    root.mainloop()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["desktop", "research", "review", "inline"], default="desktop")
    main(parser.parse_args().mode)
