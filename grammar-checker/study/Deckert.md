# Academic prose with 50 target problems per text

Katharina Deckert (29 October 2026), [*A Corpus Linguistic Perspective on Error Detection and Correction in English Academic Texts. There’s an AI for That?*](https://doi.org/10.62408/ai-ling.v5i1.68), AI-Linguistica 5(1). [Methods, pp. 12–15](https://ai-ling.publia.org/ai_ling/article/download/68/60/963#page=12) · [Results, Table 2](https://ai-ling.publia.org/ai_ling/article/download/68/60/963#page=18) · [Glossary and annotated texts, pp. 35–40](https://ai-ling.publia.org/ai_ling/article/download/68/60/963#page=35).

## What the two sets of rows mean

| System | Source | Repair % | Deletion % | Target % | Partial % | Det F₀.₅ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| DeepL Write default | Paper | 64.3 | 11.7 | 76 | 0 | 0.61 |
| GPT-5 | Paper | 69.4 | 0 | 69 | 0 | 0.91 |
| GPT-4o mini | Paper | 60.0 | 0 | 60 | 0 | 0.89 |
| Wortliga | Paper | 57.0 | 0 | 57 | 0 | 0.90 |
| Paperpal | Paper | 51.0 | 0.3 | 51 | 0 | 0.78 |
| Grammarly Free | Paper | 46.3 | 0 | 46 | 28 | 0.79 |
| Trinka Lite | Paper | 45.3 | 0 | 45 | 2 | 0.78 |
| DeepL corrections only | Paper | 37.0 | 0.7 | 38 | 0 | 0.76 |
| ProWritingAid | Paper | 25.3 | 0 | 25 | 25 | 0.72 |
| Editor | Replay | 17.3 | — | 17.3 | — | 0.62 |
| Ensemble | Replay | 28.7 | — | 28.7 | — | 0.72 |
| Web | Replay | 17.3 | — | 17.3 | — | 0.62 |

**Paper rows.** Free services accessed in October 2025. The author introduced typical advanced learner problems into three synthetic academic texts, with British and American spelling variants. The dedicated tools received both versions. Academic style was requested when possible, except for DeepL’s neutral setting. The two GPTs each saw 50 trials per text and variety. Results average across trials. Only tools that reached 45% suitability or detection F₀.₅ above 0.70 on the first text were taken forward. LanguageTool's one-text result in Table 1 (23% and 0.59) is therefore outside this table.

Repair means adequate corrections. Deletion covers cases where a rewrite eliminates the relevant wording and the author judges the result adequate. Target percent is their sum, using the paper’s published rounding. Partial means an unfinished correction, including some premium-only fixes. All text changes outside the marked targets count as additional changes. A tool can receive detection credit for flagging the right location with a poor answer or no usable replacement.

**Replay rows.** We processed each reconstructed paragraph with the same English sentence splitter and frozen models as the editor. Each sentence was an independent request. We used the US dictionary throughout, without adaptation or style instructions. We applied all displayed edits to score the complete passage. Each annotated target counts at most once. We give repair credit when the revised target equals a listed correction, normalizing whitespace and curly apostrophes. We give no separate credit for free paraphrases or deletions outside the key. Dashes indicate no separate grading for that column. The replay target column is a strict, automatic proxy for human suitability. It may undercount good solutions.

Detection uses a proposed change touching the annotated span, including insertions at its left edge or strictly inside. For a missing preposition we include the two surrounding words in the span. We count each other edit as an extra. The tables report the mean of the six F₀.₅ values. Each one uses 5 × detected / (5 × detected + 4 × extra + missed). This is a detection score. It cannot be interchanged with the correction F₀.₅ used on CWEB. We reviewed the disagreements. A missing “to” inserted at the start of a marked verb is an attempted correction, even where the inflection is still wrong. If we count such prefix insertions as extra edits instead, the detection scores fall to 0.53 for Editor and 0.68 for Ensemble. The 52 and 86 successful repairs stay the same. We report both conventions because we chose the boundary rule after inspecting these cases. The two regional versions share most words, and each target construction repeats across topics. Treat this as a diagnostic on three passages. The same texts do not imply identical human and automatic grading.

## Which types of issue transfer?

Each of the five category columns has 60 opportunities. The last three columns count all six versions together.

| System | Prepositions | Grammar | Word choice | Collocations | Register | Matched | Detected | Extra |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Editor | 36 | 16 | 0 | 0 | 0 | 52 | 78 | 2 |
| Ensemble | 48 | 34 | 0 | 0 | 4 | 86 | 108 | 4 |
| Web | 36 | 16 | 0 | 0 | 0 | 52 | 78 | 2 |

| System | Text | Key match | Touched, no match | Missed | Extra | Detection F₀.₅ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Editor | t1-us | 7 | 3 | 40 | 0 | 0.556 |
| Editor | t1-uk | 7 | 3 | 40 | 0 | 0.556 |
| Editor | t2-us | 9 | 5 | 36 | 1 | 0.636 |
| Editor | t2-uk | 9 | 5 | 36 | 1 | 0.636 |
| Editor | t3-us | 10 | 5 | 35 | 0 | 0.682 |
| Editor | t3-uk | 10 | 5 | 35 | 0 | 0.682 |
| Ensemble | t1-us | 14 | 4 | 32 | 0 | 0.738 |
| Ensemble | t1-uk | 14 | 4 | 32 | 0 | 0.738 |
| Ensemble | t2-us | 15 | 3 | 32 | 2 | 0.692 |
| Ensemble | t2-uk | 15 | 3 | 32 | 2 | 0.692 |
| Ensemble | t3-us | 14 | 4 | 32 | 0 | 0.738 |
| Ensemble | t3-uk | 14 | 4 | 32 | 0 | 0.738 |
| Web | t1-us | 7 | 3 | 40 | 0 | 0.556 |
| Web | t1-uk | 7 | 3 | 40 | 0 | 0.556 |
| Web | t2-us | 9 | 5 | 36 | 1 | 0.636 |
| Web | t2-uk | 9 | 5 | 36 | 1 | 0.636 |
| Web | t3-us | 10 | 5 | 35 | 0 | 0.682 |
| Web | t3-uk | 10 | 5 | 35 | 0 | 0.682 |

## Reproduction and licensing

The [input reconstruction](deckert_input.py) extracts the printed figures from the author's PDF with Poppler and Tesseract. It removes annotations, repairs OCR errors and expands only printed spelling alternatives and parenthesized commas. We use the listed US spellings with the optional comma and UK spellings without it. It checks all 28 paragraphs against a separately verified transcription. Document versions split into 108 sentence requests. Original passages and model outputs stay in the local cache. The [offset and answer key](results/deckert-offsets.json) records the code, zero-based half-open character offsets within each paragraph and 24-hex-digit SHA-256 prefixes of normalized accepted completions. [Per-code results](results/deckert.json) retain the detected and matched codes.

The article, figures and underlying texts are © Katharina Deckert, 2026, [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). The derived research fixtures and transcription adjustments are distributed under the same license. Keep them out of commercial product training and packaging. They are used for independent noncommercial evaluation. Reproduce the joint run with [the experiment instructions](README.md#commercial-study-replays).
