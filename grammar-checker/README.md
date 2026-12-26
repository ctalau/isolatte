# Isolatte English grammar checker

An English editor and a checking API. The default installation runs offline on CPU. The source checkout also includes a private GPU option for research.

## Precision and recall experiment

[Five-page paper](study/Tournament.pdf) · [Results and limitations](study/Tournament.md) · [Run the new checker](study/Tournament-setup.md)

We compared DeepSeek prompts, Gemma, Qwen4 and Muse Glimmer, then trained a filter on their proposed edits. On a disjoint confirmation sample, Balanced improved exact edit F1 from 46.27 to 57.69 over our earlier DeepSeek Review. A separate high-precision configuration changed 9 of 250 accepted sentences but recalled only 38.8% of reference edits. These hosted research profiles are separate from the offline build.

## Editor recommendation

**Pilot [Editor in inline mode](study/README.md#editor-pilot)** for an English editor where writers can opt in to a private inference service. It checks completed sentences, preserves technical terms, offers one suggestion at a time and supports dismiss, undo and a personal dictionary. The standalone build stays offline.

On [real web text](study/PairedWeb.md) Editor repaired 195 of 803 agreed edits and changed 204 of 4,335 sentences left intact by both annotators. LanguageTool’s local December snapshot recovered 183 and changed 697. With the same safeguards and its general dictionary rule disabled it recovered 134 and changed 188. This comparison supports the balance of corrections and interruptions. It does not show lower harm than carefully configured LanguageTool or parity with commercial tools.

The main limits are missed errors, time to reach a remote GPU and unresolved training-data rights. Verify user tolerance and licensing before product rollout. [Final decision](study/PAPER.md#123-decision) · [Held-out technical writing](study/EditorResults.md) · [Suggestion audit and typing replay](study/EditorAudit.md)

## December 2026 study

[Research paper](study/PAPER.md) · [PDF](study/Grammar-checking-2026.pdf) · [Reproduction and inference workers](study/README.md) · [Academic evidence on commercial products](study/Products.md)

We evaluated ten new CPU and GPU configurations on 12,160 inputs each, including full CWEB and a separate CTSEG paired challenge. We also rescored six published CoNLL prediction sets. The paper covers detection, accepted repairs, interventions, latency, memory and the traffic needed to make a dedicated GPU economical. The follow-up integrated the chosen profile into the editor and tested 1,020 further inputs from Python documentation against seven alternatives.

We also ran our strongest CoNLL configuration, Ensemble, and the more conservative Editor on two studies’ original inputs. On [500 single-error questions](study/Sahu.md), Ensemble matched 176 keys and Editor 115. The authors recorded 222 for Grammarly in 2020. A [2026 article on academic prose](study/Deckert.md) exposed gaps in word choice and collocations. See [how the models and client turn a sentence into a suggestion](study/PAPER.md#115-how-a-sentence-becomes-a-suggestion).

For explicit review, [DeepSeek V4.1 Flash 1214 with a second pass](study/Spelling.md) scored 306/500 and 222/300 on these tests. It interrupted 183/500 accepted web sentences. The hybrid spelling layer helped Ensemble reach 225/500, but introduced 216 additional interventions across 4,335 controls. Both remain research options outside the default editor.

## Earlier editor benchmark

[Results and engine descriptions](RESULTS.md) · [All measured scores](TABLES.md) · [100 technical examples with each engine’s outputs](EXAMPLES.md) · [2026 research and commercial products](CURRENT.md)

The comparison includes the English services shipped in LibreOffice, two LanguageTool releases, Hunspell with and without LanguageTool, Harper, Google MediaPipe, GPT-6 Luna and local models. We measured typed decision models separately. The public tests use CoNLL-2014 M², JFLEG GLEU and CWEB ERRANT. The [protocol](bench/README.md) distinguishes official test sets, the common website sample, the complete website test, and two original diagnostic sets.

**The main limitation is missed edits.** On all 6,845 CWEB test sentences Desktop recovered 86 of 803 edits both reviewers specified identically. LanguageTool's December snapshot recovered 183 and Luna recovered 522. Among the 4,335 sentences both reviewers left alone, the three systems changed 99, 697 and 1,172 respectively. A change can be a valid suggestion or an unwanted intervention. Current Word, Google Docs and Grammarly have no matched product run here.

## Try it

For a standalone Linux x86-64 build see [build and verification](packaging/README.md). Extract the entire ZIP and run `./isolatte/isolatte --desktop`. The app uses the desktop mode only.

For a source installation, run the following in this folder. Tested on Linux with Python 3.12.14. Tk is needed for the editor. The CLI works without a display.

```sh
uv venv --python 3.12
source .venv/bin/activate
uv pip install -r requirements.txt onnx==1.20.1
python -m checker.setup
python -m checker 'My brother have two cat.'
python -m checker.desktop
```

Setup fetches a pinned Proofbird model, checks the hashes, and quantizes the weights from 433 MB to 109 MB. Allow space for both files during setup. The original FP32 file and the conversion dependency `onnx` can be removed after conversion. Keep `onnxruntime`. The editor checks after a 75 ms typing pause, defers suggestions touching an unfinished final word until about 600 ms of inactivity, and discards stale results. Click an underline, use **Next** to navigate, and press Ctrl+Enter or **Accept** to apply one change and recheck. Undo is available.

### Domain terms

Use **Add word** with a selection or the caret in a word. The CLI and editor share a newline-delimited UTF-8 dictionary at `~/.isolatte-words.txt`. Edit that file while the checker is closed to forget a term. A different file can be selected in the CLI.

```sh
python -m checker --dictionary project.txt --learn ChatGPT --learn slop --learn LLM
python -m checker --dictionary project.txt 'The LLM have five layers.'
```

Learning is explicit and local. The checker adds the term to Harper's spelling dictionary, blocks edits to that token case-insensitively and clears cached findings. It still checks surrounding grammar. For example, the last command proposes changing **have** to **has**. A term does not teach a new pronunciation, part of speech or preferred capitalization. Use single words or acronyms, up to 100 characters.

### Integrate with an editor

Keep a worker alive. Starting a process for each keystroke would add seconds. Send one JSON object per line, read one response per line, and keep the request version on the caller side. Ignore old responses after the buffer changes. Pass `typing` only when editing at the end of the buffer. Send a final request without it after the pause.

```sh
python -m checker --jsonl --dictionary project.txt <<'END'
{"learn":"isolatte"}
{"text":"We use isolatte. She have two ca","typing":true}
{"text":"We use isolatte. She have two cats."}
END
```

A check returns `edits` and a preview in `corrected`. Each edit has zero-based half-open `start` and `end` offsets in **Unicode code points**, the `original` substring, `replacement`, `message`, and `rule`. Model edits may include a softmax `confidence`, which is not an empirically calibrated probability of correctness. An insertion has equal offsets. In JavaScript or Java, convert code point offsets to UTF-16 indices before editing. Check the original text again before applying a suggestion. Invalid requests return an `error` field. The protocol is sequential.

```python
from checker import Checker

checker = Checker(dictionary="project.txt", words=["OpenAI", "Isolatte"])
checker.learn("LLM")
for edit in checker.check("The LLM have five layers."):
    print(edit["original"], edit["replacement"])
```

Use one instance per worker. Only changed sentences require inference. The checker stores the most recent buffer as sentence strings plus a 256-entry in-memory cache. Closing the worker releases that data. Newlines and sentence-ending punctuation delimit checks, with exceptions for some abbreviations. Very long lines are split into at most 600-character chunks. The model skips chunks over 512 encoded tokens. Markdown code fences, inline code, common URLs, email addresses, numbers and identifiers receive protection, but this is a plain-text checker. For structured documents, extract the user-visible prose first.

## Additional modes for non-commercial research

The RoBERTa weights are [restricted to non-commercial use](https://huggingface.co/gotutiyan/gector-roberta-base-5k). Both optional modes need the separate download. The standalone ZIP omits them.

```sh
python -m baselines.roberta
python -m checker.desktop --mode review
python -m checker --mode research 'I want go home.'
```

* `desktop` runs one quantized Proofbird pass. The local decoder uses the first WordPiece, a sentence-level error gate, a per-edit threshold of 0.75, a verb table and selected plural and replacement guards. Narrow rules handle frequent acronym agreement, complements and spacing. Harper supplies filtered grammar and spelling candidates. A single nearby typo in a lowercase word is a safer spelling target than an unknown name.
* `research` uses one RoBERTa pass with a 0.75 confidence threshold and the filtered Harper layer. It covers insertions and more preposition errors.
* `review` runs both. Proofbird and local grammar rules have priority. To avoid competing repairs such as changing both words in “This are”, RoBERTa can only add edits away from the first pass. The same spelling and protected-span logic follows. This mode is a candidate for an explicit proofreading command.

## Reproduce

Install `uv pip install -r requirements-dev.txt` inside the venv. Run `python -m pytest -q`. Tests requiring an optional model, JVM or display skip when unavailable. For headless editor tests on Linux use `xvfb-run -a python -m pytest -q`.

For the default checker alone, run the following after setup.

```sh
python bench/data/fetch.py
python -m bench.run desktop
python -m bench.m2 desktop
python -m bench.typing_speed
```

For the original local research run, install Java 17 or newer and run `bash bench/reproduce.sh`. This includes non-commercial weights and evaluation corpora. Read the [data terms](bench/data/README.md), [baseline details](baselines/README.md) and [research notes](RESEARCH.md) before reuse. Model and corpus downloads are ignored by Git. The script does not rent GPUs. The [expanded benchmark](bench/EXPERIMENTS.md) documents additional setup, isolated scoring environments, and optional paid runs. [Model sources and license notes](RESEARCH.md) cover the included weights and research controls.
