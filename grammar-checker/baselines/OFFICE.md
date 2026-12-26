# Office and spelling comparisons

**`lightproof` measures LibreOffice’s own English services.** We started The Document Foundation’s [LibreOffice 26.8.4.1 Linux x86-64 build](https://downloadarchive.documentfoundation.org/libreoffice/old/26.8.4.1/deb/x86_64/) headless with a fresh profile, the bundled English extension and a private local UNO pipe. We queried the configured services for `en-US`, then invoked them through LibreOffice’s bundled Python. The check fails if either service returns an unexpected implementation name.

| What we queried | Observed in the clean profile |
| --- | --- |
| `LinguServiceManager.getConfiguredServices` for `Proofreader` | `org.libreoffice.comp.pyuno.Lightproof.en` |
| The same method for `SpellChecker` | `org.openoffice.lingu.MySpellSpellChecker`, backed by [Hunspell](https://github.com/LibreOffice/core/blob/libreoffice-26.8.4.1/lingucomponent/source/spellcheck/spell/sspellimp.cxx) |
| `LinguProperties` | Automatic spelling and uppercase checking on, words with digits off |
| `/org.openoffice.Office.Linguistic/GrammarChecking` | `IsAutoCheck` and `IsInteractiveCheck` true |
| `GrammarChecking/LanguageTool` | `IsEnabled` false, no server URL configured |

[LibreOffice’s configuration schema](https://github.com/LibreOffice/core/blob/libreoffice-26.8.4.1/officecfg/registry/schema/org/openoffice/Office/Linguistic.xcs#L296-L415) documents these defaults. Its [English extension](https://github.com/LibreOffice/dictionaries/blob/e7f163feb2beaf526135132d8716e68e19d2716e/en/Linguistic.xcu) registers Lightproof. In a clean profile the extension’s [optional checks](https://github.com/LibreOffice/dictionaries/blob/e7f163feb2beaf526135132d8716e68e19d2716e/en/pythonpath/lightproof_opts_en.py) default to `spaces` and `times`. Unconditional rules such as some repeated words and article corrections also run. Other distributions may package language extensions separately.

LibreOffice’s [LanguageTool Server settings](https://help.libreoffice.org/latest/en-US/text/shared/optionen/languagetools.html) let users enable a service and set its URL. The benchmarks here use no remote proofreading service.

## What each comparison includes

- **`hunspell`** calls the native Hunspell 1.7.2 C API via Python ctypes. The [pinned en_US dictionary](https://github.com/LibreOffice/dictionaries/tree/e7f163feb2beaf526135132d8716e68e19d2716e/en) matches the two files in the tested LibreOffice package byte for byte. It checks spelling in isolation and cannot detect agreement errors between correctly spelled words.
- **`hunspell-lt`** is an experimental combination. It replaces LanguageTool 6.8’s sole active en-US dictionary rule, `MORFOLOGIK_RULE_EN_US`, with the standalone Hunspell pass. It keeps LanguageTool’s other rules, including contextual checks. The Java API runs locally. This setup does not measure LibreOffice’s server integration or LanguageTool Premium.
- **`lightproof`** calls LibreOffice’s [XProofreader](https://api.libreoffice.org/docs/idl/ref/interfacecom_1_1sun_1_1star_1_1linguistic2_1_1XProofreader.html) once on the complete input and [XSpellChecker](https://api.libreoffice.org/docs/idl/ref/interfacecom_1_1sun_1_1star_1_1linguistic2_1_1XSpellChecker.html) on individual words. The measured latency includes the Python worker and UNO calls per word. Writer’s UI, automatic formatting, document language detection and interactive acceptance are outside this test.

All three use the same spelling token boundaries. The adapter keeps internal apostrophes, splits at hyphens, and skips email addresses and HTTP(S) or www links. Writer’s own segmentation may differ. The standalone adapters skip words with digits to match LibreOffice’s default. The grammar engines still see the whole text. We take the first suggestion per actionable finding and prefer grammar over spelling on overlaps. An underline without a proposed fix contributes no edit. Scores therefore measure automatic first-choice corrections, including unwanted changes to valid text. A user can decline these suggestions.

## Reproduction

Run from `grammar-checker/` with the project environment active. Tested on Debian 13 x86-64 with Python 3.12. The two standalone Hunspell runs require the system library `libhunspell-1.7-0` (tested Debian version `1.7.2+really1.7.2-10+b4`). The hybrid also requires Java 17+ and [the local LanguageTool setup](README.md). The UNO run needs `dpkg-deb` and the Linux libraries required by LibreOffice. The setup checks the archive SHA-256 and unpacks it privately under `.cache/office/` without system installation. Allow about 1.3 GB of free space during extraction.

```sh
python -m pip install -r baselines/requirements.txt
python -m baselines.languagetool
python -m baselines.office
python -m baselines.office_lightproof
python -m unittest -v tests.test_office
for engine in hunspell hunspell-lt lightproof; do
  python -m bench.run "$engine"
  python -m bench.m2 "$engine"
  python -m bench.extend_cweb "$engine"
done
```

[Benchmark setup and metrics](../bench/README.md) describe corpus preparation and scoring. Local integration tests skip missing optional engines. All three ran in the measured environment. The downloaded dictionary carries the [SCOWL and Ispell notices](https://github.com/LibreOffice/dictionaries/blob/e7f163feb2beaf526135132d8716e68e19d2716e/en/README_en_US.txt). The separate LibreOffice distribution includes its own license notices. These components are benchmark dependencies and stay out of the desktop bundle.

## Vocabulary diagnostic

With the desktop checker and the dependencies above installed, run `python -m bench.vocabulary` to recreate [the paired comparison](../results/vocabulary.json). Each model processes all 100 technical inputs twice. Between passes the program teaches only `ChatGPT`, `slop` and `LLM`. It uses Hunspell’s `Hunspell_add` for both Hunspell variants, the active English Morfologik rule’s `addIgnoreTokens` for standalone LanguageTool 6.8, Harper’s word import, and the desktop checker’s `learn` method. All changes stay in memory. All other rules and first-suggestion selection remain active.

Only four inputs contain a taught term. Two are clean and two contain errors. An exact repair must retain the term and fix the nearby error, either a repeated article or a misspelling. The remaining 96 inputs check whether changing the dictionary has side effects. These four examples can illustrate behavior but are too few to estimate the benefit of a project dictionary.

| Checker | Clean inputs changed out of 50, before → after | Exact repairs out of 50, before → after | Exact repairs near taught terms out of 2 |
| --- | ---: | ---: | ---: |
| Hunspell | 20 → 19 | 4 → 5 | 0 → 1 |
| Hunspell + LanguageTool | 20 → 19 | 25 → 27 | 0 → 2 |
| LanguageTool 6.8 | 7 → 7 | 29 → 29 | 2 → 2 |
| Harper | 15 → 15 | 18 → 18 | 2 → 2 |
| Desktop | 1 → 1 | 31 → 31 | 2 → 2 |

Both Hunspell variants stopped changing “ChatGPT” to “Chatting” and “LLM” to “LL”. One clean example also contained “DITA”, which still changed to “DICTA”. The other three engines already preserved the three taught terms. All five produced identical outputs before and after on the 96 inputs without these terms.
