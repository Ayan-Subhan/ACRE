# Gotham, ladder rung 3 (HGB family): cost-split views, learned fusion

Same 42,505 windows, folds, seeds [7, 42, 2026] and 1% budget as rungs 1 and 2. Percentages on held-out devices.

## Pooled over the four folds, mean over seeds

| model                               |   balanced_accuracy |   recall |   fpr |   sd_over_seeds |
|:------------------------------------|--------------------:|---------:|------:|----------------:|
| Rung 3: three views, learned fusion |               98.8  |    98.07 |  0.46 |            0.08 |
| one HGB on the shared vector        |               98.96 |    98.35 |  0.43 |            0.13 |
| view C alone (host behaviour)       |               98.77 |    97.94 |  0.4  |            0.04 |
| view A alone (flow statistics)      |               56.76 |    13.77 |  0.25 |            0.02 |
| view B alone (sequence summary)     |               56.88 |    13.93 |  0.17 |            0.05 |

## Per fold, mean over seeds

| model                        | metric              |   fold 0 |   fold 1 |   fold 2 |   fold 3 |   worst |
|:-----------------------------|:--------------------|---------:|---------:|---------:|---------:|--------:|
| Rung 3                       | balanced_accuracy   |    97.67 |    98.23 |    99.53 |    99.59 |   97.67 |
| Rung 3                       | recall              |    95.62 |    97.19 |    99.55 |    99.53 |   95.62 |
| Rung 3                       | fpr                 |     0.29 |     0.73 |     0.48 |     0.36 |    0.73 |
| Rung 3                       | recall_Recon        |    97.24 |   100    |    99.84 |    99.97 |   97.24 |
| Rung 3                       | recall_C2           |    89.04 |    87.37 |    98.93 |    83.33 |   83.33 |
| Rung 3                       | recall_BruteForce   |    99.1  |   100    |   100    |   100    |   99.1  |
| Rung 3                       | recall_DDoS         |   100    |   100    |   100    |    97.33 |   97.33 |
| Rung 3                       | recall_ToolTransfer |    87.88 |    90.91 |    90.91 |   100    |   87.88 |
| one HGB on the shared vector | balanced_accuracy   |    97.14 |    99.51 |    99.54 |    99.55 |   97.14 |
| one HGB on the shared vector | recall              |    94.55 |    99.71 |    99.55 |    99.39 |   94.55 |
| one HGB on the shared vector | fpr                 |     0.28 |     0.68 |     0.46 |     0.3  |    0.68 |
| one HGB on the shared vector | recall_Recon        |    95.52 |   100    |    99.84 |    99.79 |   95.52 |
| one HGB on the shared vector | recall_C2           |    89.19 |    99.09 |    98.93 |    84.44 |   84.44 |
| one HGB on the shared vector | recall_BruteForce   |   100    |   100    |   100    |   100    |  100    |
| one HGB on the shared vector | recall_DDoS         |   100    |   100    |   100    |    97.33 |   97.33 |
| one HGB on the shared vector | recall_ToolTransfer |    90.91 |    90.91 |    90.91 |   100    |   90.91 |

## What the meta-learner learned

Coefficient on each view's logit:

|      |      A |     B |     C |
|:-----|-------:|------:|------:|
| mean | -0.04  | 1.444 | 0.937 |
| std  |  0.566 | 0.451 | 0.094 |
| min  | -0.584 | 0.58  | 0.826 |
| max  |  1.453 | 2.177 | 1.143 |

## The probe: one view made to look benign

Recall on the test attack windows after the named view's columns are replaced with a benign window's. 'none' is the unmodified test set. An upper bound on a view-limited attacker, not a realizable attack.

| view replaced   |   rung 3 |   shared model |
|:----------------|---------:|---------------:|
| none            |    97.97 |          98.3  |
| A               |    97.89 |          95.25 |
| B               |    91.37 |          98.1  |
| AB              |    92.8  |          94.47 |
| C               |    13.15 |          13.79 |

The same, per attack class (rung 3 / shared model):

| view replaced   | Recon       | C2          | BruteForce   | DDoS        | ToolTransfer   |
|:----------------|:------------|:------------|:-------------|:------------|:---------------|
| A               | 99.0 / 95.9 | 90.1 / 92.6 | 99.9 / 89.1  | 98.2 / 97.0 | 92.4 / 81.0    |
| B               | 94.4 / 98.5 | 84.4 / 92.9 | 79.8 / 99.9  | 78.6 / 98.4 | 83.9 / 93.2    |
| AB              | 95.6 / 95.3 | 85.1 / 91.7 | 85.0 / 88.0  | 80.5 / 94.0 | 85.6 / 79.0    |
| C               | 10.9 / 10.9 | 0.7 / 0.9   | 63.1 / 63.7  | 27.5 / 43.7 | 16.0 / 15.5    |
