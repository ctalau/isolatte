# Isolatte English grammar checker

Extract the entire archive with `unzip` and keep the `_internal` folder next to the executable. Open a terminal in the extracted `isolatte` folder. This build targets Linux x86-64 with glibc 2.28 or newer, `libstdc++.so.6`, `libgcc_s.so.1` and `libz.so.1`. The editor needs an X11 or XWayland desktop. No model download, Python installation or internet connection is needed to check text.

## Editor

Run `./isolatte --desktop`. Type or paste text, then click an underlined issue. Review the proposed change before choosing **Accept** or pressing Ctrl+Enter. **Next** moves through suggestions. Place the caret in a word or select it and choose **Add word** to remember a term. Names and acronyms are saved as plain text in `~/.isolatte-words.txt`. Edit the file with the checker closed to forget a term.

## Command line

```sh
./isolatte 'She have two cat.'
./isolatte --learn ChatGPT --learn LLM --learn slop
./isolatte --help
```

For use while typing, keep a single process open. Send one JSON object per line on standard input and read one response per line on standard output. The following example uses a separate dictionary in the current folder.

```sh
./isolatte --jsonl --dictionary words.txt <<'END'
{"learn":"Isolatte"}
{"text":"She have two cat."}
{"text":"She has two ca","typing":true}
END
```

Suggestions can miss errors or change meaning. This experimental build has no established quality equivalence with a commercial checker.

## Credits and modifications

The checker uses Harper via harper-py and Patrick Andrew Hartnett’s [Proofbird English GECToR model](https://huggingface.co/proofbird/gector-bert-en/tree/2afde13759fb56bdb2b3d72ccd94dc16a2adbe10) under Apache 2.0. Isolatte modified the Proofbird model by applying ONNX Runtime dynamic signed INT8 quantization to its FP32 weights. The resulting file is `_internal/.cache/pb/model.int8.onnx`. Proofbird’s original `LICENSE` and `NOTICE` accompany that file. Other notices and build versions are under `licenses/`.
