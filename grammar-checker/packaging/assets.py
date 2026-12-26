"""Install only the CPU model, end-user guide and license notices."""

import hashlib
import json
import shutil
import sys
import sysconfig
from importlib.metadata import distribution
from pathlib import Path
from urllib.request import urlopen


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def copy(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)


def model(target):
    manifest = json.loads(Path("checker/models.json").read_text())["pb"]
    files = manifest["files"]
    del files["model.onnx"]
    files["model.int8.onnx"] = "0a3bf00159dc25254221eda9b3eae22046be822a3cc8ada2ecef04e8e8c69e01"
    for name, sha256 in files.items():
        src = Path(".cache/pb") / name
        if not src.is_file() or digest(src) != sha256:
            raise RuntimeError(f"Rebuild {src} with python -m checker.setup pb")
        copy(src, target / name)


# These upstream projects omit the license text from the installed wheel
# or interpreter distribution. Cache notices only after verifying them.
NOTICES = {
    "tokenizers": (
        "huggingface/tokenizers/v0.22.2/LICENSE",
        "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    ),
    "tcl": (
        "tcltk/tcl/core-9-0-4/license.terms",
        "c0a69a2bfd757361ec7e6143973b103c90409316b49e9c88db26ad6388e79f16",
    ),
    "tk": (
        "tcltk/tk/core-9-0-4/license.terms",
        "2cde822b93ca16ae535c954b7dfe658b4ad10df2a193628d1b358f1765e8b198",
    ),
}


def notices(target):
    copy(Path("../LICENSE"), target / "Isolatte.txt")
    copy(Path(sysconfig.get_path("stdlib")) / "LICENSE.txt", target / "Python.txt")
    for package in (
        "harper-py",
        "numpy",
        "onnxruntime",
        "PyInstaller",
        "PyYAML",
        "typing-extensions",
    ):
        dist = distribution(package)
        for path in dist.files:
            if (
                "licenses" in path.parts
                or "sboms" in path.parts
                or path.name in {"LICENSE", "ThirdPartyNotices.txt"}
            ):
                copy(dist.locate_file(path), target / path)
    for project, (url, sha256) in NOTICES.items():
        cache = Path(".cache/package") / f"{project}-license.txt"
        if not cache.exists() or digest(cache) != sha256:
            with urlopen("https://raw.githubusercontent.com/" + url, timeout=60) as response:
                data = response.read()
            if hashlib.sha256(data).hexdigest() != sha256:
                raise RuntimeError(f"Invalid {project} notice")
            cache.write_bytes(data)
        copy(cache, target / f"{project}.txt")


if __name__ == "__main__":
    app = Path(sys.argv[1])
    model(app / "_internal/.cache/pb")
    notices(app / "licenses")
    copy(Path("packaging/QUICKSTART.md"), app / "README.md")
    copy(Path("packaging/requirements-linux.txt"), app / "licenses/build-versions.txt")
