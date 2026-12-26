"""The Document Foundation's LibreOffice 26.8.4.1 via private PyUNO pipes.

Run python -m baselines.office_lightproof to unpack the Linux x86-64 build.
Only setup uses the network. The worker runs under LibreOffice's own Python.
"""

import hashlib
import json
import os
import signal
import subprocess
import sys
import tarfile
import time
import uuid
import weakref
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

CACHE = Path(__file__).resolve().parents[1] / ".cache" / "office"
PROGRAM = CACHE / "lo/opt/libreoffice26.8/program"
ARCHIVE = "LibreOffice_26.8.4.1_Linux_x86-64_deb.tar.gz"
SHA256 = "85f94dd96f82406b84270e3818666ef3a906a5963105fcf4c8e7724d3e6bff75"


def download():
    if (PROGRAM / "python").is_file():
        return
    CACHE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=CACHE) as tmp:
        base = Path(tmp)
        distribution = base / ARCHIVE
        url = f"https://downloadarchive.documentfoundation.org/libreoffice/old/26.8.4.1/deb/x86_64/{ARCHIVE}"
        digest = hashlib.sha256()
        with urlopen(url, timeout=180) as src, distribution.open("wb") as target:
            while chunk := src.read(1024 * 1024):
                digest.update(chunk)
                target.write(chunk)
        if digest.hexdigest() != SHA256:
            raise ValueError(f"{ARCHIVE} failed SHA-256 verification")
        # Extract the relocatable runtime privately. No package installation.
        with tarfile.open(distribution, "r:gz") as archive:
            for member in archive:
                if member.isfile() and member.name.endswith(".deb"):
                    archive.extract(member, base, filter="data")
                    subprocess.run(
                        ["dpkg-deb", "-x", base / member.name, base / "lo"], check=True
                    )
        (base / "lo").rename(CACHE / "lo")


def _close(proc):
    proc.stdin.close()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    proc.stdout.close()


class Lightproof:
    def __init__(self):
        if not (PROGRAM / "python").is_file():
            raise FileNotFoundError("Run python -m baselines.office_lightproof first")
        self.proc = subprocess.Popen(
            [PROGRAM / "python", "-u", Path(__file__).resolve(), "--worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.close = weakref.finalize(self, _close, self.proc)
        if self.proc.stdout.readline().strip() != "ready":
            self.close()
            raise RuntimeError("Could not start LibreOffice UNO worker")

    def check(self, text: str) -> list[dict]:
        print(json.dumps(text), file=self.proc.stdin, flush=True)
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("LibreOffice UNO worker exited")
        return json.loads(line)


def _serve(ctx):
    from com.sun.star.lang import Locale
    from office import TOKEN

    def service(name):
        return ctx.ServiceManager.createInstanceWithContext(
            "com.sun.star.linguistic2." + name, ctx
        )

    loc = Locale("en", "US", "")
    grammar = service("Proofreader")
    spell = service("SpellChecker")
    if grammar.getImplementationName() != "org.libreoffice.comp.pyuno.Lightproof.en":
        raise RuntimeError("Expected Lightproof.en in the English extension")
    if (
        spell.getImplementationName() != "org.openoffice.lingu.MySpellSpellChecker"
        or not spell.hasLocale(loc)
    ):
        raise RuntimeError("Expected LibreOffice's en-US Hunspell service")
    print("ready")
    for line in sys.stdin:
        text = json.loads(line)
        edits = []
        # This specific Python extension reports Python code-point offsets.
        result = grammar.doProofreading("bench", text, loc, 0, len(text), ())
        for issue in result.aErrors:
            if issue.aSuggestions:
                edits.append(
                    {
                        "start": issue.nErrorStart,
                        "end": issue.nErrorStart + issue.nErrorLength,
                        "replacement": issue.aSuggestions[0],
                        "message": issue.aShortComment,
                        "rule": issue.aRuleIdentifier,
                    }
                )
        # Keep the same word boundaries as the standalone Hunspell comparison.
        for match in TOKEN.finditer(text):
            word = match["word"]
            if not word:
                continue
            found = spell.spell(word, loc, ())
            if found:
                alternatives = found.getAlternatives()
                if alternatives:
                    edits.append(
                        {
                            "start": match.start(),
                            "end": match.end(),
                            "replacement": alternatives[0],
                            "rule": "LO_HUNSPELL_EN_US",
                            "message": "Possible spelling mistake.",
                        }
                    )
        print(json.dumps(edits))


def _worker():
    import uno
    from com.sun.star.connection import NoConnectException

    ctx = uno.getComponentContext()
    resolver = ctx.ServiceManager.createInstanceWithContext(
        "com.sun.star.bridge.UnoUrlResolver", ctx
    )
    address = f"pipe,name=lo-{uuid.uuid4().hex};urp;StarOffice.ComponentContext"
    with TemporaryDirectory(dir=CACHE) as profile:
        proc = subprocess.Popen(
            [
                PROGRAM / "soffice",
                "-env:UserInstallation=" + Path(profile).as_uri(),
                "--accept=" + address,
                "--headless",
                "--nologo",
                "--nodefault",
                "--norestore",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            start_new_session=True,
            env=dict(os.environ, HOME=profile, SAL_USE_VCLPLUGIN="svp"),
        )
        try:
            deadline = time.monotonic() + 30
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    remote = resolver.resolve("uno:" + address)
                except NoConnectException:
                    time.sleep(0.1)
                    continue
                _serve(remote)
                return
            raise RuntimeError("LibreOffice did not open a private UNO pipe")
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait()


if __name__ == "__main__":
    if "--worker" in sys.argv:
        _worker()
    else:
        download()
