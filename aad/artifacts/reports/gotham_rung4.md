# Gotham, ladder rung 4: causal views fused by conformal p-values

View outputs from scripts/29 (the first plan's models) and scripts/26 (the earlier stand-ins). Each view flags at p <= alpha/3 with alpha = 1%, so the budget is the same 1% as every earlier rung, here as a guarantee under exchangeability instead of a threshold fitted on validation rows. Percentages on held-out devices, 4 folds, 3 seeds.

## One model swapped at a time

From the stand-ins to the first plan's models, one view per row, pooled calibration:

| models                                                                                 |   rung 3 bal. acc. |   rung 3 FPR |   rung 4 bal. acc. |   rung 4 recall |   rung 4 FPR |   rung 4 worst fold | rung 4 FPR per fold       |
|:---------------------------------------------------------------------------------------|-------------------:|-------------:|-------------------:|----------------:|-------------:|--------------------:|:--------------------------|
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  |              99.65 |         0.49 |              99.49 |           99.37 |         0.38 |               98.61 | 0.70 / 0.18 / 0.34 / 0.30 |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          |              99.64 |         0.49 |              99.48 |           99.36 |         0.41 |               98.6  | 0.71 / 0.17 / 0.48 / 0.30 |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   |              99.47 |         0.78 |              99.12 |           99.29 |         1.04 |               98.15 | 1.59 / 0.22 / 2.39 / 0.24 |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) |              98.22 |         2.82 |              98.14 |           99.51 |         3.22 |               97.28 | 3.43 / 2.12 / 2.92 / 4.25 |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              |              98.98 |         1.22 |              98.76 |           99.03 |         1.52 |               97.32 | 1.78 / 0.63 / 2.80 / 1.08 |

## Family 'first': LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models)

Pooled over the four folds, mean over seeds. The last column is the achieved false-alarm rate per fold, which is the check on the guarantee:

| fusion                                       |   balanced_accuracy |   recall |   fpr |   worst_fold |   sd_over_seeds | fpr_per_fold              |
|:---------------------------------------------|--------------------:|---------:|------:|-------------:|----------------:|:--------------------------|
| rung 3, learned (causal)                     |               98.22 |    99.27 |  2.82 |        96.92 |            0.11 | 3.16 / 2.06 / 2.11 / 3.76 |
| rung 4, conformal, pooled calibration        |               98.14 |    99.51 |  3.22 |        97.28 |            0.07 | 3.43 / 2.12 / 2.92 / 4.25 |
| rung 4, conformal, overlap-group calibration |               97.41 |    99.51 |  4.7  |        96.29 |            0.08 | 5.41 / 3.64 / 4.82 / 4.95 |

### pooled calibration

Share of benign test windows each view flags on its own (target 0.33% each):

|   view A |   view B |   view C |
|---------:|---------:|---------:|
|     0.18 |     0.88 |     2.18 |

Recall per attack class (mean over folds and seeds, and the worst fold):

| class        |   mean |   worst fold |
|:-------------|-------:|-------------:|
| Recon        |  99.28 |        97.1  |
| C2           | 100    |       100    |
| BruteForce   | 100    |       100    |
| DDoS         |  99.64 |        98.55 |
| ToolTransfer | 100    |       100    |

Outcomes, as a share of the windows in each row. The probe rows are attack windows with one view's score replaced by a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| windows                     |   pass |   alert |   suspected evasion |   detected |
|:----------------------------|-------:|--------:|--------------------:|-----------:|
| benign windows              |  96.82 |    1.02 |                2.16 |       3.18 |
| attack windows              |   0.52 |   95.16 |                4.32 |      99.48 |
| attack, view A faked        |   0.52 |    9.68 |               89.79 |      99.48 |
| attack, view B faked        |   3.52 |   92.16 |                4.32 |      96.48 |
| attack, views A and B faked |   9.86 |    0.26 |               89.88 |      90.14 |
| attack, view C faked        |   1.95 |   97.89 |                0.16 |      98.05 |

### group calibration

Share of benign test windows each view flags on its own (target 0.33% each):

|   view A |   view B |   view C |
|---------:|---------:|---------:|
|     0.46 |      1.3 |     3.02 |

Recall per attack class (mean over folds and seeds, and the worst fold):

| class        |   mean |   worst fold |
|:-------------|-------:|-------------:|
| Recon        |  99.28 |        97.1  |
| C2           | 100    |       100    |
| BruteForce   | 100    |       100    |
| DDoS         |  99.64 |        98.55 |
| ToolTransfer | 100    |       100    |

Outcomes, as a share of the windows in each row. The probe rows are attack windows with one view's score replaced by a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| windows                     |   pass |   alert |   suspected evasion |   detected |
|:----------------------------|-------:|--------:|--------------------:|-----------:|
| benign windows              |  95.3  |    1.7  |                3    |       4.7  |
| attack windows              |   0.52 |   97.13 |                2.35 |      99.48 |
| attack, view A faked        |   0.52 |    9.2  |               90.28 |      99.48 |
| attack, view B faked        |   2.69 |   94.96 |                2.35 |      97.31 |
| attack, views A and B faked |   8.74 |    0.88 |               90.38 |      91.26 |
| attack, view C faked        |   1.68 |   98.24 |                0.08 |      98.32 |

Test windows whose group had fewer than 299 calibration windows and fell back to the pooled set: 17.8%.

Score chosen per flow view (count over folds and seeds): view A: {'mean': 9, 'max': 3}, view B: {'mean': 10, 'max': 2}.

## Family 'plan': scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)

Pooled over the four folds, mean over seeds. The last column is the achieved false-alarm rate per fold, which is the check on the guarantee:

| fusion                                       |   balanced_accuracy |   recall |   fpr |   worst_fold |   sd_over_seeds | fpr_per_fold              |
|:---------------------------------------------|--------------------:|---------:|------:|-------------:|----------------:|:--------------------------|
| rung 3, learned (causal)                     |               99.65 |    99.79 |  0.49 |        99.23 |            0.02 | 0.81 / 0.34 / 0.54 / 0.29 |
| rung 4, conformal, pooled calibration        |               99.49 |    99.37 |  0.38 |        98.61 |            0.06 | 0.70 / 0.18 / 0.34 / 0.30 |
| rung 4, conformal, overlap-group calibration |               99.35 |    99.47 |  0.77 |        98.48 |            0.06 | 0.96 / 0.98 / 0.56 / 0.56 |

### pooled calibration

Share of benign test windows each view flags on its own (target 0.33% each):

|   view A |   view B |   view C |
|---------:|---------:|---------:|
|     0.14 |     0.18 |     0.08 |

Recall per attack class (mean over folds and seeds, and the worst fold):

| class        |   mean |   worst fold |
|:-------------|-------:|-------------:|
| Recon        |  99.25 |        97.01 |
| C2           | 100    |       100    |
| BruteForce   | 100    |       100    |
| DDoS         |  96.5  |        90    |
| ToolTransfer | 100    |       100    |

Outcomes, as a share of the windows in each row. The probe rows are attack windows with one view's score replaced by a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| windows                     |   pass |   alert |   suspected evasion |   detected |
|:----------------------------|-------:|--------:|--------------------:|-----------:|
| benign windows              |  99.62 |    0.3  |                0.08 |       0.38 |
| attack windows              |   0.64 |   90.19 |                9.17 |      99.36 |
| attack, view A faked        |   0.8  |    7.78 |               91.42 |      99.2  |
| attack, view B faked        |   4.94 |   85.89 |                9.17 |      95.06 |
| attack, views A and B faked |   8.36 |    0.12 |               91.52 |      91.64 |
| attack, view C faked        |   1.95 |   98.03 |                0.02 |      98.05 |

### group calibration

Share of benign test windows each view flags on its own (target 0.33% each):

|   view A |   view B |   view C |
|---------:|---------:|---------:|
|     0.45 |      0.3 |     0.07 |

Recall per attack class (mean over folds and seeds, and the worst fold):

| class        |   mean |   worst fold |
|:-------------|-------:|-------------:|
| Recon        |  99.25 |        97.01 |
| C2           | 100    |       100    |
| BruteForce   | 100    |       100    |
| DDoS         |  98.84 |        97.44 |
| ToolTransfer | 100    |       100    |

Outcomes, as a share of the windows in each row. The probe rows are attack windows with one view's score replaced by a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| windows                     |   pass |   alert |   suspected evasion |   detected |
|:----------------------------|-------:|--------:|--------------------:|-----------:|
| benign windows              |  99.23 |    0.69 |                0.07 |       0.77 |
| attack windows              |   0.55 |   90.84 |                8.61 |      99.45 |
| attack, view A faked        |   0.71 |    8.28 |               91.01 |      99.29 |
| attack, view B faked        |   3.5  |   87.89 |                8.61 |      96.5  |
| attack, views A and B faked |   8.23 |    0.73 |               91.04 |      91.77 |
| attack, view C faked        |   1.7  |   98.28 |                0.02 |      98.3  |

Test windows whose group had fewer than 299 calibration windows and fell back to the pooled set: 17.8%.

Score chosen per flow view (count over folds and seeds): view A: {'mean': 8, 'max': 4}, view B: {'mean': 11, 'max': 1}.

## Family 'network': AAD's MLP on views A and C, 1D-CNN on view B

Pooled over the four folds, mean over seeds. The last column is the achieved false-alarm rate per fold, which is the check on the guarantee:

| fusion                                       |   balanced_accuracy |   recall |   fpr |   worst_fold |   sd_over_seeds | fpr_per_fold              |
|:---------------------------------------------|--------------------:|---------:|------:|-------------:|----------------:|:--------------------------|
| rung 3, learned (causal)                     |               99.24 |    99.23 |  0.75 |        97.91 |            0.23 | 1.24 / 1.02 / 0.54 / 0.25 |
| rung 4, conformal, pooled calibration        |               99.34 |    99.34 |  0.66 |        98.32 |            0.15 | 1.23 / 0.54 / 0.62 / 0.33 |
| rung 4, conformal, overlap-group calibration |               97.81 |    99.46 |  3.83 |        96.45 |            0.61 | 4.97 / 4.58 / 3.31 / 2.59 |

### pooled calibration

Share of benign test windows each view flags on its own (target 0.33% each):

|   view A |   view B |   view C |
|---------:|---------:|---------:|
|     0.21 |     0.18 |     0.32 |

Recall per attack class (mean over folds and seeds, and the worst fold):

| class        |   mean |   worst fold |
|:-------------|-------:|-------------:|
| Recon        |  99.24 |        96.97 |
| C2           | 100    |       100    |
| BruteForce   | 100    |       100    |
| DDoS         |  95.8  |        90    |
| ToolTransfer | 100    |       100    |

Outcomes, as a share of the windows in each row. The probe rows are attack windows with one view's score replaced by a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| windows                     |   pass |   alert |   suspected evasion |   detected |
|:----------------------------|-------:|--------:|--------------------:|-----------:|
| benign windows              |  99.32 |    0.36 |                0.32 |       0.68 |
| attack windows              |   0.66 |   93.59 |                5.74 |      99.34 |
| attack, view A faked        |   1.07 |    4.77 |               94.17 |      98.93 |
| attack, view B faked        |   2.53 |   91.72 |                5.74 |      97.47 |
| attack, views A and B faked |   5.57 |    0.21 |               94.22 |      94.43 |
| attack, view C faked        |   1.5  |   98.47 |                0.03 |      98.5  |

### group calibration

Share of benign test windows each view flags on its own (target 0.33% each):

|   view A |   view B |   view C |
|---------:|---------:|---------:|
|      3.3 |      0.3 |     0.35 |

Recall per attack class (mean over folds and seeds, and the worst fold):

| class        |   mean |   worst fold |
|:-------------|-------:|-------------:|
| Recon        |  99.24 |        96.97 |
| C2           | 100    |       100    |
| BruteForce   | 100    |       100    |
| DDoS         |  98.48 |        96.15 |
| ToolTransfer | 100    |       100    |

Outcomes, as a share of the windows in each row. The probe rows are attack windows with one view's score replaced by a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| windows                     |   pass |   alert |   suspected evasion |   detected |
|:----------------------------|-------:|--------:|--------------------:|-----------:|
| benign windows              |  96.14 |    3.54 |                0.32 |       3.86 |
| attack windows              |   0.57 |   95.39 |                4.05 |      99.43 |
| attack, view A faked        |   0.99 |    6.37 |               92.64 |      99.01 |
| attack, view B faked        |   1.34 |   94.61 |                4.05 |      98.66 |
| attack, views A and B faked |   4.99 |    2.56 |               92.45 |      95.01 |
| attack, view C faked        |   1.27 |   98.7  |                0.03 |      98.73 |

Test windows whose group had fewer than 299 calibration windows and fell back to the pooled set: 17.8%.

Score chosen per flow view (count over folds and seeds): view A: {'mean': 9, 'max': 3}, view B: {'mean': 11, 'max': 1}.
