# Reproduce the precision and recall experiment

[Experiment report](Tournament.md) · [PDF](Tournament.pdf) · [Prompt and model definitions](tournament.py) · [Fit](tour_gate.py) · [Scoring](tour_eval.py)

## Try a single paragraph

Run from the grammar-checker directory in the main environment with OPENROUTER_API_KEY set. The command sends the paragraph to third parties and bills the configured account. Only submit material you have permission to share. Use a single ordinary paragraph. The checker returns edits in Unicode code points and never modifies a file.

```sh
echo 'The results is ready.' | python -m study.tour_check f1
```

Use f1 for Balanced, f05 for Precise, recall for Coverage, vote2 through vote5 for fixed agreement, or strict for a single conservative call. The module is experimental and is separate from the desktop app. Protect personal terms, skip embedded code and validate remote output before integrating into a product.

## Replay the research runs

Use the [main study setup](README.md) with the pinned dictionary, the CTSEG archive, CWEB source and annotation files, the Sahu and Deckert inputs and the two earlier deep-review and deep-critic caches. All material stays in ignored caches. The optional CLI above only needs the main Python dependencies, trained coefficients and the API key for the five modes described above.

The following commands incur charges. Never reuse a cache for changed prompts. Commands resume by ID. Ensure every stage finishes before starting a dependent stage. A failed stage can be run again. Model availability and outputs vary.

```sh
python -m study.tournament dev baseline ds gemma qwen muse strict broad
python -m study.tournament dev critic judge final referee
python -m study.tour_gate
python -m study.tournament test strict ds broad gemma muse publish
python -m study.tournament test judge final referee revise
for part in web confirm; do
    python -m study.tournament "$part" baseline ds broad strict gemma muse publish
    python -m study.tournament "$part" critic final referee judge revise
done
python -m study.tour_eval
python -m study.tour_report
```

The report and PDF can be rebuilt offline from committed counts with only the final command. The dev, web and confirm splits use Python random seeds 137, 137 and 601. The study inputs are hashed in the results. Only source text and optional model drafts or dictionary guesses enter the request. The two API stages of earlier Review v1 on the published studies use the saved predictions from the previous trial.

## Scope of inference

The web scores count exact contiguous token changes using the repository’s SequenceMatcher alignment. The first reference is fixed before scoring. The JSON includes sensitivity to swapping annotators. A changed web control on A or B means any string difference. The Sahu comparison uses only visible word changes for its separate web column. The bootstrap resamples whole sentences jointly for all systems, with 5,000 draws and seed 42. Each interval in ci or confirm_ci has a lower and upper vector in precision, recall and F1 order, relative to Review v1. These are unadjusted descriptive intervals. Template dependence, probabilistic API responses and earlier familiarity with these public tasks limit generalization.
