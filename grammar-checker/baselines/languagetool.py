"""LanguageTool 6.8 via its Java API. Run as a module once to download."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen
from zipfile import ZipFile

RELEASE = "LanguageTool-6.8"
URL = (
    f"https://github.com/jxmorris12/language_tool_python/releases/download/{RELEASE}/{RELEASE}.zip"
)
SHA256 = "6a7f6b67b779ae9505f7579f0c41453ea8d1bd72ae750bdc2c55ba974281467d"
CACHE = Path(__file__).resolve().parent / "cache"
JAR = CACHE / RELEASE / "languagetool.jar"


def download() -> None:
    if JAR.is_file():
        return
    CACHE.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=CACHE) as tmp:
        archive = Path(tmp) / (RELEASE + ".zip")
        digest = sha256()
        with urlopen(URL, timeout=90) as response, archive.open("wb") as target:
            while chunk := response.read(1024 * 1024):
                digest.update(chunk)
                target.write(chunk)
        if digest.hexdigest() != SHA256:
            raise ValueError(f"{RELEASE} archive failed SHA-256 verification")
        with ZipFile(archive) as distribution:
            distribution.extractall(tmp)
        (Path(tmp) / RELEASE).rename(CACHE / RELEASE)


class LanguageTool:
    """One local checker backed by the process-wide JVM, released on exit."""

    def __init__(self):
        import jpype

        if not JAR.is_file():
            raise FileNotFoundError("Run python -m baselines.languagetool first")
        if not jpype.isJVMStarted():
            jpype.startJVM("-Xmx1g", classpath=[str(JAR)])
        languages = jpype.JClass("org.languagetool.Languages")
        self.tool = jpype.JClass("org.languagetool.JLanguageTool")(
            languages.getLanguageForShortCode("en-US")
        )
        self.string = jpype.JString

    def check(self, text: str) -> list[dict]:
        edits = []
        source = self.string(text)
        for match in self.tool.check(source):
            suggestions = match.getSuggestedReplacements()
            if not suggestions:
                continue
            # Java offsets count UTF-16 units. Python slices count code points.
            start = source.codePointCount(0, match.getFromPos())
            end = source.codePointCount(0, match.getToPos())
            replacement = str(suggestions[0])
            if text[start:end] != replacement:
                message = (
                    str(match.getMessage())
                    .replace("<suggestion>", "“")
                    .replace("</suggestion>", "”")
                )
                edits.append(
                    {
                        "start": start,
                        "end": end,
                        "replacement": replacement,
                        "message": message,
                        "rule": str(match.getRule().getId()),
                    }
                )
        return edits


if __name__ == "__main__":
    download()
    print(JAR)
