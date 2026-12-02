# Gotham, ladder rung 3, per-flow form: each view at its own unit

View A on flows, view B on packet sequences, view C on host windows; flow verdicts carried to every window in the flow's span and reduced to maximum and mean. Same 42,505 windows, folds, seeds and 1% budget as every earlier rung. Percentages on held-out devices.

## Family 'plan': boosted trees on views A and C, 1D-CNN on view B

Pooled over the four folds, mean over seeds:

| model                                       |   balanced_accuracy |   recall |   fpr |   worst_fold |   sd_over_seeds |
|:--------------------------------------------|--------------------:|---------:|------:|-------------:|----------------:|
| Rung 3, per-flow views, learned fusion      |               99.47 |    99.64 |  0.7  |        98.69 |            0.11 |
| Rung 3, window-level views (scripts/24)     |               98.8  |    98.07 |  0.46 |        97.67 |            0.08 |
| one model on the shared vector (scripts/24) |               98.96 |    98.35 |  0.43 |        97.14 |            0.13 |
| view A alone, per-flow form                 |               98.66 |    98.44 |  1.13 |        97.71 |            0.3  |
| view B alone, per-flow form                 |               98.77 |    98.32 |  0.78 |        96.68 |            0.11 |
| view C alone                                |               98.78 |    97.96 |  0.4  |        96.65 |            0.03 |

Recall per attack class, rung 3 per-flow, per fold (mean over seeds):

| class        |   fold 0 |   fold 1 |   fold 2 |   fold 3 |   worst |
|:-------------|---------:|---------:|---------:|---------:|--------:|
| Recon        |    97.78 |      100 |      100 |      100 |   97.78 |
| C2           |   100    |      100 |      100 |      100 |  100    |
| BruteForce   |   100    |      100 |      100 |      100 |  100    |
| DDoS         |   100    |      100 |      100 |      100 |  100    |
| ToolTransfer |   100    |      100 |      100 |      100 |  100    |

Meta-learner coefficients:

|      |   A max |   A mean |   B max |   B mean |   B absent |     C |
|:-----|--------:|---------:|--------:|---------:|-----------:|------:|
| mean |   0.178 |    0.976 |   0.223 |    0.342 |          0 | 1.122 |
| std  |   0.238 |    0.646 |   0.185 |    0.176 |          0 | 0.233 |

Probe, recall on attack windows after one view's verdict is replaced with a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| view replaced   |   per-flow rung 3 |   window-level rung 3 |   shared model |   Recon |     C2 |   BruteForce |   DDoS |   ToolTransfer |
|:----------------|------------------:|----------------------:|---------------:|--------:|-------:|-------------:|-------:|---------------:|
| none            |             99.62 |                 97.97 |          98.3  |   99.45 | 100    |       100    | 100    |         100    |
| A               |             95.71 |                 97.89 |          95.25 |   98.13 |  87.62 |        98.93 |  96.78 |          93.18 |
| B               |             98.83 |                 91.37 |          98.1  |   99.14 |  97.56 |       100    |  99.12 |          96.21 |
| AB              |             85.89 |                 92.8  |          94.47 |   90.23 |  65.25 |        93.49 |  85.38 |          74.96 |
| C               |             98.22 |                 13.15 |          13.79 |   98.64 |  98.64 |       100    |  83.81 |          99.24 |

The class columns are the per-flow form's recall for that class.

## Family 'network': AAD's MLP on views A and C, 1D-CNN on view B

Pooled over the four folds, mean over seeds:

| model                                       |   balanced_accuracy |   recall |   fpr |   worst_fold |   sd_over_seeds |
|:--------------------------------------------|--------------------:|---------:|------:|-------------:|----------------:|
| Rung 3, per-flow views, learned fusion      |               98.93 |    98.68 |  0.82 |        96.57 |            0.1  |
| Rung 3, window-level views (scripts/24)     |               97.84 |    96.39 |  0.72 |        95.5  |            0.27 |
| one model on the shared vector (scripts/24) |               98.31 |    97.39 |  0.77 |        96.96 |            0.56 |
| view A alone, per-flow form                 |               95.89 |    92.58 |  0.81 |        93.5  |            1.73 |
| view B alone, per-flow form                 |               98.77 |    98.32 |  0.78 |        96.68 |            0.11 |
| view C alone                                |               97.86 |    96.42 |  0.69 |        95.46 |            0.52 |

Recall per attack class, rung 3 per-flow, per fold (mean over seeds):

| class        |   fold 0 |   fold 1 |   fold 2 |   fold 3 |   worst |
|:-------------|---------:|---------:|---------:|---------:|--------:|
| Recon        |    92.44 |   100    |   100    |   100    |   92.44 |
| C2           |    99.7  |    99.85 |   100    |   100    |   99.7  |
| BruteForce   |   100    |   100    |   100    |   100    |  100    |
| DDoS         |   100    |   100    |    96.15 |    97.33 |   96.15 |
| ToolTransfer |   100    |   100    |   100    |   100    |  100    |

Meta-learner coefficients:

|      |   A max |   A mean |   B max |   B mean |   B absent |     C |
|:-----|--------:|---------:|--------:|---------:|-----------:|------:|
| mean |   0.046 |    0.283 |   0.547 |    0.518 |          0 | 1.206 |
| std  |   0.235 |    0.407 |   0.268 |    0.205 |          0 | 0.38  |

Probe, recall on attack windows after one view's verdict is replaced with a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| view replaced   |   per-flow rung 3 |   window-level rung 3 |   shared model |   Recon |    C2 |   BruteForce |   DDoS |   ToolTransfer |
|:----------------|------------------:|----------------------:|---------------:|--------:|------:|-------------:|-------:|---------------:|
| none            |             98.62 |                 96.22 |          97.26 |   98.11 | 99.89 |       100    |  98.37 |         100    |
| A               |             98.35 |                 96.18 |          90.03 |   98.22 | 98.6  |       100    |  96.3  |         100    |
| B               |             92.22 |                 96.19 |          96.45 |   92.58 | 88.6  |        99.45 |  94.69 |          91.67 |
| AB              |             85.86 |                 95.99 |          87.18 |   88.49 | 66.85 |        99.11 |  91.65 |          83.96 |
| C               |             91.4  |                  7.72 |          14.6  |   96.21 | 77.87 |        97.13 |  71.74 |          96.21 |

The class columns are the per-flow form's recall for that class.
