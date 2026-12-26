# Does adding a dictionary close the gap?

[Paper](PAPER.md) · [Run instructions](README.md#spelling-and-deepseek-follow-up) · [Full aggregates](results/spell-trial.json)

## Systems

**Ensemble** uses the exact three-pass outputs from the original study. The three extensions below all start with those same outputs. We align suggestions on the original input. We put spelling first when spans overlap and keep the remaining grammar edits. This avoids paying for another GPU request and can occasionally displace a good grammar correction. The base suggestion engine stays unchanged.

* **Hunspell** takes the first en-US suggestion on every actionable unknown word. It can aggressively replace names, acronyms and terms from other regions.
* **Context** uses the same candidate positions. It skips short words, nonalphabetic tokens, unusual casing and capitalized words away from position zero. It masks one suspect word in its original sentence and asks [BERT base uncased](https://huggingface.co/google-bert/bert-base-uncased/tree/86b5e0934494bd15c9632b12f734a8a67f723594) to predict the missing token. It considers the 200 most probable tokens with probability at least 0.0005, requiring alphabetic text and SequenceMatcher similarity of at least 0.65 to the source. It maximizes probability times similarity to the eighth power with a factor of three for the dictionary’s first choice. If nothing qualifies it abstains. The exponents and cutoffs are heuristics. This implementation cannot correct real-word confusions on its own or propose multi-token replacements.
* **Hybrid** gives Context priority and adds a fallback to Hunspell when the source has at least four lowercase letters and the replacement is a single alphabetic word. [Word selection](context_spell.py) · [Merge policy and metrics](spell_trial.py)

**Flash** sends the original sentence or paragraph to DeepSeek V4.1 Flash 1214 through OpenRouter. One system prompt requests minimal proofreading with register appropriate to the prose. **Review** passes the original, Flash draft and dictionary suggestions to the same model with an independent revision instruction. Both use temperature zero and disabled reasoning. The model never sees the reference, item ID or commercial decisions. We evaluate each stage separately. No best-of selection. [Prompts and request code](deep_review.py) · [Sequential review function](deep_probe.py)

## How to read the numbers

* [Sahu](Sahu.md) measures one successful first change per question. The all-edits sensitivity uses the initial set of suggestions. The paired intervals resample unique source sentences. Comparisons are exploratory with pointwise intervals. Each spelling rule also trades some earlier correct answers for new ones.
* [Deckert](Deckert.md) uses the same 300 marked targets and automatic strict scoring. Flash and Review receive 28 paragraphs, giving them more context than the 108 local sentence units. This is a system comparison. Adjacent rewrites can merge with the targeted span and fail an otherwise valid match. The published human suitability measure gives additional credit for paraphrases and deletions. Detection F₀.₅ penalizes edits outside target spans. These are additional edits, some of which can be good.
* CWEB controls contain text unchanged by both annotators. A modification counts as an interruption regardless of whether an alternative is acceptable. We count newly touched controls and controls no longer touched separately. The common sample draws 500 controls without replacement using Python seed 42. The full local run covers all 4,335. No sending the full web corpus to the API.
* CTSEG uses the first of six pairs for each of the 263 grammar items, with source and first reference checked separately. Joint success requires an exact listed correction on the erroneous side and no change on the control. This subset covers many constructions with little repetition. It is not the full CTSEG evaluation.
* Main API timing uses 12 concurrent workers. The Review total there sums both request times, excluding scheduling and local hints. The sequential probe runs each pair end to end including hints with concurrency one. Repeated inputs can benefit from caching. Costs sum the returned usage.cost field, including any caching benefit. Prices and routes can change. No estimate includes app rendering or editor debounce.

## Audit of potential false alarms

On the 500 CWEB controls, we reviewed every **newly touched sentence** from the three local extensions. We also sampled 30 changed sentences per API stage and 30 from the raw Ensemble output for orientation. The [audit script](spell_audit.py) deduplicates identical source and output pairs and shuffles them without engine names, producing 195 cases. One AI reviewer inspected short before/after spans and expanded some cases to sentence context. We marked clear damage such as corrupting an acronym, replacing a person’s name or losing a technical distinction. Uncertain changes, helpful changes and discretionary style edits remain unmarked. This conservative label cannot measure every unwanted suggestion.

| Source | Reviewed | Clearly damaging |
|---|---:|---:|
| New with Hunspell | 95 | 86 |
| New with Context | 15 | 13 |
| New with Hybrid | 26 | 24 |
| Ensemble sample | 30 | 8 |
| Flash sample | 30 | 0 |
| Review sample | 30 | 0 |

For example, substituting “undeserved” for “underserved” changes the meaning. The local rows exclude cases where the base model already intervened, even if the spelling change also damaged that sentence. The three samples below those rows have a different denominator. Zero in 30 is consistent with a nontrivial population risk. Many edits were optional, such as expanding contractions. No human evaluation was performed. The much broader change counts are the better measure of how frequently a writer may be interrupted.

## Using the research checker

From the experiment directory with the main environment, dictionary and API key installed, call the two-stage reviewer explicitly. The original paragraph and draft go to a third party. Only use text you have permission to send.

```python
from baselines.office import Hunspell
from study.deep_probe import review

corrected, timing = review("The results is ready.", Hunspell())
```

The function returns a proposed paragraph and timing and cost data. It does not modify the document. Before integration, review outbound data handling, protect user terms, validate reply format and show an editable diff.
