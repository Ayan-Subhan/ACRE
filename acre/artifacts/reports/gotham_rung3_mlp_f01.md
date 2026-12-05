# Gotham, ladder rung 3 (MLP family): cost-split views, learned fusion

Same 42,505 windows, folds, seeds [7, 42, 2026] and 1% budget as rungs 1 and 2. Percentages on held-out devices.

## Pooled over the four folds, mean over seeds

| model                               |   balanced_accuracy |   recall |   fpr |   sd_over_seeds |
|:------------------------------------|--------------------:|---------:|------:|----------------:|
| Rung 3: three views, learned fusion |               96.27 |    93.53 |  0.98 |            0.78 |
| one MLP on the shared vector        |               96.97 |    95    |  1.05 |            1.19 |
| view C alone (host behaviour)       |               96.99 |    94.97 |  0.99 |            0.23 |
| view A alone (flow statistics)      |               58.79 |    92.14 | 74.56 |            0.21 |
| view B alone (sequence summary)     |               58.8  |    92.2  | 74.6  |            0.24 |

## Per fold, mean over seeds

| model                        | metric              |   fold 0 |   fold 1 |   worst |
|:-----------------------------|:--------------------|---------:|---------:|--------:|
| Rung 3                       | balanced_accuracy   |    95.5  |    97.08 |   95.5  |
| Rung 3                       | recall              |    91.99 |    95.14 |   91.99 |
| Rung 3                       | fpr                 |     1    |     0.97 |    1    |
| Rung 3                       | recall_Recon        |    92.57 |    99.95 |   92.57 |
| Rung 3                       | recall_C2           |    86.64 |    77.78 |   77.78 |
| Rung 3                       | recall_BruteForce   |    98.65 |   100    |   98.65 |
| Rung 3                       | recall_DDoS         |   100    |    99.28 |   99.28 |
| Rung 3                       | recall_ToolTransfer |   100    |    96.97 |   96.97 |
| one MLP on the shared vector | balanced_accuracy   |    96.98 |    96.96 |   96.96 |
| one MLP on the shared vector | recall              |    95.02 |    94.97 |   94.97 |
| one MLP on the shared vector | fpr                 |     1.06 |     1.05 |    1.06 |
| one MLP on the shared vector | recall_Recon        |    95.02 |    99.75 |   95.02 |
| one MLP on the shared vector | recall_C2           |    93.54 |    77.78 |   77.78 |
| one MLP on the shared vector | recall_BruteForce   |    97.3  |   100    |   97.3  |
| one MLP on the shared vector | recall_DDoS         |   100    |    99.28 |   99.28 |
| one MLP on the shared vector | recall_ToolTransfer |   100    |    93.94 |   93.94 |

## What the meta-learner learned

Coefficient on each view's logit:

|      |      A |     B |     C |
|:-----|-------:|------:|------:|
| mean |  0.377 | 0.408 | 1.313 |
| std  |  0.436 | 0.35  | 0.17  |
| min  | -0.145 | 0.03  | 1.154 |
| max  |  1.061 | 0.842 | 1.642 |

## The probe: one view made to look benign

Recall on the test attack windows after the named view's columns are replaced with a benign window's. 'none' is the unmodified test set. An upper bound on a view-limited attacker, not a realizable attack.

| view replaced   |   rung 3 |   shared model |
|:----------------|---------:|---------------:|
| none            |    93.56 |          95    |
| A               |    93.53 |          86.94 |
| B               |    93.51 |          93.42 |
| AB              |    93.48 |          82.27 |
| C               |     3.67 |          16.1  |

The same, per attack class (rung 3 / shared model):

| view replaced   | Recon       | C2          | BruteForce   | DDoS        | ToolTransfer   |
|:----------------|:------------|:------------|:-------------|:------------|:---------------|
| A               | 96.2 / 91.8 | 82.1 / 83.6 | 99.3 / 51.4  | 99.6 / 88.5 | 98.5 / 90.9    |
| B               | 96.2 / 96.5 | 82.2 / 81.6 | 99.3 / 97.6  | 99.6 / 99.6 | 98.5 / 97.0    |
| AB              | 96.2 / 87.4 | 82.1 / 80.6 | 99.3 / 41.3  | 99.6 / 85.2 | 98.5 / 78.8    |
| C               | 3.4 / 13.1  | 1.2 / 2.4   | 13.3 / 64.6  | 2.2 / 56.0  | 4.5 / 21.2     |
