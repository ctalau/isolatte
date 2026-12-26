"""Fetch licensed model assets once. Checking text never calls this module."""

import argparse
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from urllib.request import urlopen


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare(name):
    config = json.loads(Path(__file__).with_name("models.json").read_text())[name]
    root = Path(__file__).resolve().parents[1] / ".cache" / name
    root.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=root) as work:
        for filename, checksum in config["files"].items():
            target = root / filename
            if target.is_file() and digest(target) == checksum:
                continue
            print("Downloading", filename, flush=True)
            tmp = Path(work) / filename
            url = f"https://huggingface.co/{config['source']}/{filename}"
            with urlopen(url, timeout=180) as source, tmp.open("wb") as out:
                shutil.copyfileobj(source, out)
            if digest(tmp) != checksum:
                raise ValueError(f"{filename} checksum mismatch")
            tmp.replace(target)
        if name == "pb":
            from onnxruntime.quantization import QuantType, quantize_dynamic

            tmp = Path(work) / "model.int8.onnx"
            quantize_dynamic(root / "model.onnx", tmp, weight_type=QuantType.QInt8)
            tmp.replace(root / tmp.name)
    print(root, digest(root / "model.int8.onnx"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", choices=("pb", "og"), default="pb", nargs="?")
    prepare(parser.parse_args().name)
