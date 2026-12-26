# Paired uncertainty on CTSEG

The [paired challenge](Datasets.md#ctseg-replication-and-paired-controls) contains six sentence pairs per grammar item. **Joint success** means the checker produces an accepted repair on the erroneous sentence and leaves its matched reference untouched. **Changed control** counts any intervention on that reference. A positive joint-success difference favors the first system. A positive changed-control difference means it interrupts more often.

[All estimates and intervals](results/uncertainty.json) use percentage points, subtracting the second system from the first. For example, Live gained **19.90 points** in joint success over December LanguageTool (95% interval 16.92 to 22.81), with **6.97 points** more control changes (5.07 to 8.94). Quiet reduced control changes by 7.03 points compared with Live (5.58 to 8.62 fewer), while losing 29.78 points in joint success (27.06 to 32.57 fewer).

## Sampling and interpretation

We use a [cluster bootstrap](https://www.sciencedirect.com/science/article/pii/S0304407622000781). For each contrast, subtract the two systems' outcome counts within each grammar item. Divide the sum of these signed counts by 1,578 and multiply by 100. In each of 20,000 draws, sample 263 whole items with replacement and recompute that difference. Reuse the same draw across systems and outcomes, preserving the six pairs within each item. We report the 2.5th and 97.5th percentiles with linear interpolation, using NumPy PCG64 seed 20261226.

These intervals show sensitivity to the mix of grammar items under an exchangeability assumption. CTSEG is a designed syllabus with related constructions and some repeated control strings across items. Its weights need not reflect users' documents. The procedure holds checkpoints and outputs fixed. It cannot capture training, prompt or annotator variation. The 14 contrasts across two outcomes have **pointwise intervals without multiplicity adjustment**. They support exploratory comparisons. Selecting a winner from them requires confirmation on independent documents.

## Reproduction

Run from `grammar-checker/` with the local predictions present. The [script](uncertainty.py) checks complete CTSEG ID coverage and records input file digests. The subset command prints a preview. The full command additionally writes the JSON results.

```sh
python -m unittest study.test_uncertainty
python -m study.uncertainty desktop review live compact quiet
python -m study.uncertainty
```
