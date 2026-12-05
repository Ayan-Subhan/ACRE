# Gotham, ladder rung 3 (MLP family): cost-split views, learned fusion

Same 42,505 windows, folds, seeds [7, 42, 2026] and 1% budget as rungs 1 and 2. Percentages on held-out devices.

## Pooled over the four folds, mean over seeds

| model                               |   balanced_accuracy |   recall |   fpr |   sd_over_seeds |
|:------------------------------------|--------------------:|---------:|------:|----------------:|
| Rung 3: three views, learned fusion |               99.21 |    98.88 |  0.46 |            0.3  |
| one MLP on the shared vector        |               99.49 |    99.47 |  0.49 |            0.04 |
| view C alone (host behaviour)       |               98.64 |    97.69 |  0.41 |            1.15 |
| view A alone (flow statistics)      |               60.81 |    98.83 | 77.21 |            0.02 |
| view B alone (sequence summary)     |               60.57 |    98.45 | 77.32 |            0.11 |

## Per fold, mean over seeds

| model                        | metric              |   fold 2 |   fold 3 |   worst |
|:-----------------------------|:--------------------|---------:|---------:|--------:|
| Rung 3                       | balanced_accuracy   |    99.13 |    99.28 |   99.13 |
| Rung 3                       | recall              |    98.86 |    98.9  |   98.86 |
| Rung 3                       | fpr                 |     0.61 |     0.34 |    0.61 |
| Rung 3                       | recall_Recon        |    99.84 |    99.81 |   99.81 |
| Rung 3                       | recall_C2           |    96.19 |    78.89 |   78.89 |
| Rung 3                       | recall_BruteForce   |    99.57 |    99.54 |   99.54 |
| Rung 3                       | recall_DDoS         |    96.15 |    87.33 |   87.33 |
| Rung 3                       | recall_ToolTransfer |    96.97 |    98.15 |   96.97 |
| one MLP on the shared vector | balanced_accuracy   |    99.6  |    99.42 |   99.42 |
| one MLP on the shared vector | recall              |    99.83 |    99.23 |   99.23 |
| one MLP on the shared vector | fpr                 |     0.63 |     0.38 |    0.63 |
| one MLP on the shared vector | recall_Recon        |   100    |   100    |  100    |
| one MLP on the shared vector | recall_C2           |    99.24 |    84.44 |   84.44 |
| one MLP on the shared vector | recall_BruteForce   |   100    |    99.54 |   99.54 |
| one MLP on the shared vector | recall_DDoS         |   100    |    88    |   88    |
| one MLP on the shared vector | recall_ToolTransfer |   100    |   100    |  100    |

## What the meta-learner learned

Coefficient on each view's logit:

|      |     A |     B |     C |
|:-----|------:|------:|------:|
| mean | 0.919 | 0.992 | 1.252 |
| std  | 0.374 | 0.263 | 0.193 |
| min  | 0.551 | 0.595 | 1.078 |
| max  | 1.597 | 1.407 | 1.609 |

## The probe: one view made to look benign

Recall on the test attack windows after the named view's columns are replaced with a benign window's. 'none' is the unmodified test set. An upper bound on a view-limited attacker, not a realizable attack.

| view replaced   |   rung 3 |   shared model |
|:----------------|---------:|---------------:|
| none            |    98.88 |          99.53 |
| A               |    98.83 |          93.11 |
| B               |    98.87 |          99.48 |
| AB              |    98.49 |          92.09 |
| C               |    11.77 |          13.1  |

The same, per attack class (rung 3 / shared model):

| view replaced   | Recon        | C2          | BruteForce   | DDoS        | ToolTransfer   |
|:----------------|:-------------|:------------|:-------------|:------------|:---------------|
| A               | 99.8 / 95.5  | 87.5 / 91.6 | 99.3 / 55.0  | 91.1 / 89.2 | 97.6 / 90.2    |
| B               | 99.8 / 100.0 | 87.5 / 91.8 | 99.3 / 99.1  | 91.7 / 94.3 | 97.6 / 100.0   |
| AB              | 99.5 / 94.2  | 87.3 / 91.5 | 98.9 / 55.7  | 90.4 / 83.8 | 97.6 / 85.4    |
| C               | 9.2 / 9.6    | 1.1 / 1.2   | 59.4 / 63.6  | 30.2 / 52.5 | 10.7 / 13.1    |
