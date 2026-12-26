"""Export the December taggers. Build in an isolated CPU environment."""

import hashlib
import json
import shutil
import sys
import urllib.request
from pathlib import Path

CACHE = Path(".cache")
BASE = "https://huggingface.co/scianek/gec-"
PINS = {
    "distilbert-base-cased": "7031a43f3420c8fa306dffb443039d99e57bf4f5",
    "bert-base-cased": "dcf9f93322a315ea24036b1729be4fbffbb47950",
}


def export(name):
    import onnx
    from gec_tagger.export import export_to_onnx

    rev = PINS[name]
    source = CACHE / name
    target = CACHE / ("int8-" + name)
    source.mkdir(exist_ok=True)
    for filename in [
        "model.safetensors",
        "config.json",
        "tokenizer.json",
        "tokenizer_config.json",
        "special_tokens_map.json",
    ]:
        path = source / filename
        if not path.exists():
            url = BASE + name + "/resolve/" + rev + "/" + filename
            with (
                urllib.request.urlopen(url, timeout=180) as stream,
                path.with_suffix(".part").open("wb") as file,
            ):
                shutil.copyfileobj(stream, file)
            path.with_suffix(".part").replace(path)
    export_to_onnx(source, target, quantize="int8")
    # Keep large tensors separate so ORT can map them without first loading
    # a protobuf copy of all the weights into the desktop process.
    weights = target / "weights.bin"
    weights.unlink(missing_ok=True)
    graph = onnx.load(target / "model_int8.onnx")
    onnx.save_model(
        graph,
        target / "model.onnx",
        save_as_external_data=True,
        all_tensors_to_one_file=True,
        location=weights.name,
        size_threshold=8192,
    )
    print(
        json.dumps(
            {
                f.name: [f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest()]
                for f in target.iterdir()
            }
        )
    )


if __name__ == "__main__":
    for model in sys.argv[1:] or PINS:
        export(model)
