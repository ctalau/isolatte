"""Offline Hunspell and office comparisons. See OFFICE.md for setup and scope."""

import ctypes as c
import hashlib
import re
import weakref
from ctypes.util import find_library
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

CACHE = Path(__file__).resolve().parents[1] / ".cache" / "office"
URL = (
    "https://raw.githubusercontent.com/LibreOffice/dictionaries/"
    "e7f163feb2beaf526135132d8716e68e19d2716e/en/"
)
DICTIONARY = {
    "en_US.aff": "e746c882dd6f303c2c46e7452804b9201115a6942cfeb15f18f8edf774d2e24e",
    "en_US.dic": "f0b1a234bd178bdd01875b2a392a9647f888b8fe879f79c52aae62c2759b3647",
    "README_en_US.txt": "168b4c01cb841f766a72f310b065c04d09cff46376c37a81d799593ce751c371",
}
# The C API accepts individual words. Check uppercase words, skip digit-containing
# tokens, and keep internal apostrophes. Links and addresses are opaque.
TOKEN = re.compile(
    r"(?:https?://|www\.)\S+|[\w.%+-]+@[\w.-]+|(?P<word>\w+(?:['’]\w+)*)", re.IGNORECASE
)


def download():
    CACHE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=CACHE) as tmp:
        for name, digest in DICTIONARY.items():
            dest = CACHE / name
            if (
                dest.exists()
                and hashlib.sha256(dest.read_bytes()).hexdigest() == digest
            ):
                continue
            with urlopen(URL + name, timeout=60) as src:
                data = src.read()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"Unexpected digest for {name}")
            path = Path(tmp) / name
            path.write_bytes(data)
            path.replace(dest)


def _library():
    path = find_library("hunspell-1.7")
    if not path:
        raise RuntimeError(
            "Hunspell 1.7 shared library required, see baselines/OFFICE.md"
        )
    lib = c.CDLL(path)
    handle, word, count = c.c_void_p, c.c_char_p, c.c_int
    output = c.POINTER(c.POINTER(word))
    lib.Hunspell_create.argtypes = [word, word]
    lib.Hunspell_create.restype = handle
    lib.Hunspell_destroy.argtypes = [handle]
    lib.Hunspell_destroy.restype = None
    lib.Hunspell_spell.argtypes = [handle, word]
    lib.Hunspell_spell.restype = count
    lib.Hunspell_suggest.argtypes = [handle, output, word]
    lib.Hunspell_suggest.restype = count
    lib.Hunspell_free_list.argtypes = [handle, output, count]
    lib.Hunspell_free_list.restype = None
    return lib


class Hunspell:
    def __init__(self):
        if not all((CACHE / f).is_file() for f in DICTIONARY):
            raise FileNotFoundError("Run python -m baselines.office first")
        self.lib = _library()
        self.handle = self.lib.Hunspell_create(
            bytes(CACHE / "en_US.aff"), bytes(CACHE / "en_US.dic")
        )
        if not self.handle:
            raise RuntimeError("Unable to create Hunspell instance")
        weakref.finalize(self, self.lib.Hunspell_destroy, self.handle)

    def _suggest(self, word):
        token = word.encode("utf-8")
        if self.lib.Hunspell_spell(self.handle, token):
            return None
        suggestions = c.POINTER(c.c_char_p)()
        n = self.lib.Hunspell_suggest(self.handle, c.byref(suggestions), token)
        if n <= 0:
            return None
        try:
            return suggestions[0].decode("utf-8")
        finally:
            self.lib.Hunspell_free_list(self.handle, c.byref(suggestions), n)

    def check(self, text: str) -> list[dict]:
        edits = []
        for match in TOKEN.finditer(text):
            word = match["word"]
            if not word or any(ch.isdigit() for ch in word):
                continue
            replacement = self._suggest(word)
            if replacement is not None and replacement != word:
                edits.append(
                    {
                        "start": match.start(),
                        "end": match.end(),
                        "replacement": replacement,
                        "rule": "HUNSPELL_EN_US",
                        "message": "Possible spelling mistake.",
                    }
                )
        return edits


class HunspellLT:
    def __init__(self):
        from baselines.languagetool import LanguageTool

        self.spelling = Hunspell()
        self.grammar = LanguageTool()
        # Substitute Hunspell for LT's dictionary check, retaining its contextual rules.
        self.grammar.tool.disableRule("MORFOLOGIK_RULE_EN_US")

    def check(self, text: str) -> list[dict]:
        return self.grammar.check(text) + self.spelling.check(text)


def engine(name):
    if name == "hunspell":
        return Hunspell()
    if name == "hunspell-lt":
        return HunspellLT()
    if name == "lightproof":
        from baselines.office_lightproof import Lightproof

        return Lightproof()
    raise ValueError(f"Unknown office engine: {name}")


if __name__ == "__main__":
    download()
