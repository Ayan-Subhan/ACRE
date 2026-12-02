# Gotham, ladder rung 3 (MLP family): cost-split views, learned fusion

Same 42,505 windows, folds, seeds [7, 42, 2026] and 1% budget as rungs 1 and 2. Percentages on held-out devices.

## Pooled over the four folds, mean over seeds

| model                               |   balanced_accuracy |   recall |   fpr |   sd_over_seeds |
|:------------------------------------|--------------------:|---------:|------:|----------------:|
| Rung 3: three views, learned fusion |               97.84 |    96.39 |  0.72 |            0.27 |
| one MLP on the shared vector        |               98.31 |    97.39 |  0.77 |            0.56 |
| view C alone (host behaviour)       |               97.86 |    96.42 |  0.7  |            0.52 |
| view A alone (flow statistics)      |               59.91 |    95.71 | 75.89 |            0.11 |
| view B alone (sequence summary)     |               59.79 |    95.54 | 75.97 |            0.17 |

## Per fold, mean over seeds

| model                        | metric              |   fold 0 |   fold 1 |   fold 2 |   fold 3 |   worst |
|:-----------------------------|:--------------------|---------:|---------:|---------:|---------:|--------:|
| Rung 3                       | balanced_accuracy   |    95.5  |    97.08 |    99.13 |    99.28 |   95.5  |
| Rung 3                       | recall              |    91.99 |    95.14 |    98.86 |    98.9  |   91.99 |
| Rung 3                       | fpr                 |     1    |     0.97 |     0.61 |     0.34 |    1    |
| Rung 3                       | recall_Recon        |    92.57 |    99.95 |    99.84 |    99.81 |   92.57 |
| Rung 3                       | recall_C2           |    86.64 |    77.78 |    96.19 |    78.89 |   77.78 |
| Rung 3                       | recall_BruteForce   |    98.65 |   100    |    99.57 |    99.54 |   98.65 |
| Rung 3                       | recall_DDoS         |   100    |    99.28 |    96.15 |    87.33 |   87.33 |
| Rung 3                       | recall_ToolTransfer |   100    |    96.97 |    96.97 |    98.15 |   96.97 |
| one MLP on the shared vector | balanced_accuracy   |    96.98 |    96.96 |    99.6  |    99.42 |   96.96 |
| one MLP on the shared vector | recall              |    95.02 |    94.97 |    99.83 |    99.23 |   94.97 |
| one MLP on the shared vector | fpr                 |     1.06 |     1.05 |     0.63 |     0.38 |    1.06 |
| one MLP on the shared vector | recall_Recon        |    95.02 |    99.75 |   100    |   100    |   95.02 |
| one MLP on the shared vector | recall_C2           |    93.54 |    77.78 |    99.24 |    84.44 |   77.78 |
| one MLP on the shared vector | recall_BruteForce   |    97.3  |   100    |   100    |    99.54 |   97.3  |
| one MLP on the shared vector | recall_DDoS         |   100    |    99.28 |   100    |    88    |   88    |
| one MLP on the shared vector | recall_ToolTransfer |   100    |    93.94 |   100    |   100    |   93.94 |

## What the meta-learner learned

Coefficient on each view's logit:

|      |      A |     B |     C |
|:-----|-------:|------:|------:|
| mean |  0.648 | 0.7   | 1.283 |
| std  |  0.48  | 0.425 | 0.177 |
| min  | -0.145 | 0.03  | 1.078 |
| max  |  1.597 | 1.407 | 1.642 |

## The probe: one view made to look benign

Recall on the test attack windows after the named view's columns are replaced with a benign window's. 'none' is the unmodified test set. An upper bound on a view-limited attacker, not a realizable attack.

| view replaced   |   rung 3 |   shared model |
|:----------------|---------:|---------------:|
| none            |    96.22 |          97.26 |
| A               |    96.18 |          90.03 |
| B               |    96.19 |          96.45 |
| AB              |    95.99 |          87.18 |
| C               |     7.72 |          14.6  |

The same, per attack class (rung 3 / shared model):

| view replaced   | Recon       | C2          | BruteForce   | DDoS        | ToolTransfer   |
|:----------------|:------------|:------------|:-------------|:------------|:---------------|
| A               | 98.0 / 93.7 | 84.8 / 87.6 | 99.3 / 53.2  | 95.4 / 88.8 | 98.0 / 90.6    |
| B               | 98.0 / 98.2 | 84.9 / 86.7 | 99.3 / 98.3  | 95.7 / 97.0 | 98.0 / 98.5    |
| AB              | 97.8 / 90.8 | 84.7 / 86.1 | 99.1 / 48.5  | 95.0 / 84.5 | 98.0 / 82.1    |
| C               | 6.3 / 11.3  | 1.1 / 1.8   | 36.4 / 64.1  | 16.2 / 54.3 | 7.6 / 17.2     |
