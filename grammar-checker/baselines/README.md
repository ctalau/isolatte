# Local English baselines

From `grammar-checker/`, in an activated Python 3.10+ environment with Java 17+ available, run

```sh
python -m pip install -r baselines/requirements.txt
python -m baselines.languagetool
python -m unittest -v baselines.test_adapters
```

Only setup requires network access. The LanguageTool setup downloads a pinned archive and verifies its SHA-256 before extraction under `baselines/cache/`. To use Harper alone, install `harper-py==0.2.0`. The tests skip engines whose dependencies or data are missing.

| Engine | Local configuration | Distribution |
| --- | --- | --- |
| [Harper](https://github.com/Automattic/harper) | US English, plain text, default rules and overlap filtering. The unofficial [harper-py 0.2.0 bindings](https://github.com/Maksim-Burtsev/harper-py/blob/v0.2.0/Cargo.toml) pin harper-core 2.13.0. | Apache 2.0. On Linux x86-64 the native library is 19.3 MB, excluding Python. |
| [LanguageTool 6.8](https://github.com/languagetool-org/languagetool/releases/tag/v6.8) | US English, default local rules without external n-grams or premium services. JPype calls `JLanguageTool` in-process with a 1 GiB Java heap limit. | LGPL with separate third-party licenses. The [unofficial language_tool_python archive](https://github.com/jxmorris12/language_tool_python/releases/tag/LanguageTool-6.8) is 258.5 MB compressed, about 414 MB unpacked across all languages, excluding Java. |

Construct one `Harper()` or `LanguageTool()` per worker and reuse it. LanguageTool shares the process JVM until interpreter exit. Both engines return the first suggested fix per actionable finding with Python string offsets in a half-open range. Java offsets are converted from UTF-16. Simultaneously applying independent suggestions can create conflicts even on adjacent spans. For example, LanguageTool can suggest both “These” and “is” for “This are”. Present suggestions individually and recheck after accepting one.

```python
from baselines.harper import Harper

checker = Harper(words=["ChatGPT", "LLM", "slop"])
checker.add_words(["Isolatte"])
print(checker.check("We use Isolatte for an test."))
```

Harper keeps additions in memory per instance. Batch imports to avoid rebuilding its dictionary on every keystroke. A spelling exception leaves neighboring grammar rules active.
