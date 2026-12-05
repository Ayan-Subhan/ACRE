# Gotham, ladder rung 5: a learned rule over calibrated p-values

View outputs from scripts/29 (the first plan's models) and scripts/26 (the earlier stand-ins), p-values from scripts/27 (pooled calibration). Rung 5 is trained on clean windows plus attack windows with view A or view C faked; view B faked and every two-view pattern are held out. Rung 4 and rung 3 are scored on the same test windows and substitutions. 1% budget, 4 device-held-out folds, 3 seeds, percentages. Faked-view rows bound a view-limited attacker; they are not realizable attacks.

## One model swapped at a time

From the stand-ins to the first plan's models, one view per row. Clean balanced accuracy and false-alarm rate, then recall on the three held-out two-view patterns:

| models                                                                                 |   rung 4 bal. acc. |   rung 4 FPR |   rung 4 AB |   rung 4 AC |   rung 4 BC |   rung 5 bal. acc. |   rung 5 FPR |   rung 5 AB |   rung 5 AC |   rung 5 BC |
|:---------------------------------------------------------------------------------------|-------------------:|-------------:|------------:|------------:|------------:|-------------------:|-------------:|------------:|------------:|------------:|
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  |              99.49 |         0.38 |       91.69 |       97.77 |       85.91 |              98.91 |         1.17 |       54.5  |       65.09 |       47.9  |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          |              99.48 |         0.41 |       91.69 |       97.77 |       92.14 |              98.9  |         1.04 |       53.15 |       53.29 |       43.55 |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   |              99.12 |         1.04 |       91.72 |       97.63 |       92.19 |              98.76 |         1.36 |       49.96 |       60.85 |       48.87 |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) |              98.14 |         3.22 |       90.16 |       97.66 |       92.35 |              98.19 |         2.43 |       32.72 |       63.86 |       43.09 |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              |              98.76 |         1.52 |       86.54 |       97.63 |       92.25 |              98.77 |         1.22 |       19.32 |       52.68 |       35.01 |

## Family 'first': LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models)

Clean traffic, pooled over the four folds, mean over seeds:

| rule                                                       |   balanced_accuracy |   fpr |   worst_fold |   sd_over_seeds | fpr_per_fold              |
|:-----------------------------------------------------------|--------------------:|------:|-------------:|----------------:|:--------------------------|
| Rung 3: learned on raw scores, clean training              |               98.37 |  2.41 |        96.71 |            0.32 | 3.08 / 1.60 / 1.19 / 3.52 |
| raw scores, clean + faked training                         |               98.18 |  2.71 |        96.8  |            0.2  | 3.42 / 2.58 / 3.79 / 1.38 |
| Rung 4: fixed conformal rule                               |               98.14 |  3.22 |        97.28 |            0.07 | 3.43 / 2.12 / 2.92 / 4.25 |
| learned on p-values, clean training                        |               98.52 |  2.34 |        97.35 |            0.1  | 2.94 / 2.59 / 1.00 / 2.65 |
| RUNG 5: learned on p-values, clean + faked training        |               98.19 |  2.43 |        95.88 |            0.29 | 3.36 / 2.23 / 1.11 / 2.84 |
| rung 5 with a boosted-tree rule in place of the linear one |               98.07 |  2.91 |        96.78 |            0.34 | 2.90 / 1.33 / 3.83 / 3.61 |

Recall on attack windows, by which views were faked. A and C were in rung 5's training; B and the two-view patterns were not:

| rule                                                       |   none |     A |     C |   B (held out) |   AB (held out) |   AC (held out) |   BC (held out) |
|:-----------------------------------------------------------|-------:|------:|------:|---------------:|----------------:|----------------:|----------------:|
| Rung 3: learned on raw scores, clean training              |  99.1  | 98.43 | 95.96 |          91.08 |           85.7  |           79.84 |           22.28 |
| raw scores, clean + faked training                         |  99.09 | 99.19 | 97.81 |          71.28 |           55.4  |           97.7  |           57.67 |
| Rung 4: fixed conformal rule                               |  99.48 | 99.48 | 98.06 |          96.5  |           90.16 |           97.66 |           92.35 |
| learned on p-values, clean training                        |  99.36 | 95.3  | 96.84 |          94.94 |           61.08 |           18.71 |           37.65 |
| RUNG 5: learned on p-values, clean + faked training        |  98.75 | 98.3  | 98.06 |          77.81 |           32.72 |           63.86 |           43.09 |
| rung 5 with a boosted-tree rule in place of the linear one |  99.02 | 99.11 | 98.27 |          78.38 |           78.49 |           98.18 |           63.94 |

The same for C2 alone, the class that depends most on the flow views:

| rule                                                       |      A |      C |     B |    AB |    AC |    BC |
|:-----------------------------------------------------------|-------:|-------:|------:|------:|------:|------:|
| Rung 3: learned on raw scores, clean training              |  96.05 |  91.23 | 69.09 | 49.66 | 73.3  | 19.42 |
| raw scores, clean + faked training                         | 100    |  98.18 | 58.95 | 33.02 | 97.3  | 44.75 |
| Rung 4: fixed conformal rule                               | 100    |  99.73 | 86.91 | 58.48 | 99.77 | 78.84 |
| learned on p-values, clean training                        |  83.14 |  96.32 | 80.75 | 32.44 | 17.31 | 33.17 |
| RUNG 5: learned on p-values, clean + faked training        |  98.63 | 100    | 72.28 | 23.59 | 62.29 | 34.47 |
| rung 5 with a boosted-tree rule in place of the linear one | 100    |  99.77 | 60.49 | 42.91 | 99.77 | 56.63 |

Worst fold of the recall under each pattern, for rung 4 and rung 5:

| rule                                                       |     A |     C |     B |    AB |    AC |    BC |
|:-----------------------------------------------------------|------:|------:|------:|------:|------:|------:|
| Rung 4: fixed conformal rule                               | 97.97 | 95.52 | 93.74 | 83.23 | 94.96 | 88.7  |
| RUNG 5: learned on p-values, clean + faked training        | 95.12 | 95.12 | 16.24 |  4.82 | 47.1  |  4.16 |
| rung 5 with a boosted-tree rule in place of the linear one | 96.84 | 95.24 | 30.2  | 54.62 | 95.15 |  3.1  |

Share of attack windows both caught and named 'suspected evasion' (view C flags, view A passes, read off the same p-values):

| rule                                                |   none |     A |    C |    B |    AB |   AC |   BC |
|:----------------------------------------------------|-------:|------:|-----:|-----:|------:|-----:|-----:|
| Rung 4: fixed conformal rule                        |   4.32 | 89.79 | 0.16 | 4.32 | 89.8  | 2.15 | 0.16 |
| RUNG 5: learned on p-values, clean + faked training |   3.71 | 88.93 | 0.13 | 2.95 | 32.18 | 2.14 | 0.09 |

Weights the rule puts on each view's -log10(p):

| rule                                                |   A mean |   B mean |   C mean |   A sd |   B sd |   C sd |
|:----------------------------------------------------|---------:|---------:|---------:|-------:|-------:|-------:|
| learned on p-values, clean training                 |    2.021 |    1.873 |    2.696 |  0.49  |  0.307 |  0.34  |
| RUNG 5: learned on p-values, clean + faked training |    1.916 |    2.913 |    1.877 |  0.881 |  1.219 |  0.696 |

Attack windows available to fit each rule: median 266 per fold, plus two faked copies of each for the faked-view variants.

## Family 'plan': scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)

Clean traffic, pooled over the four folds, mean over seeds:

| rule                                                       |   balanced_accuracy |   fpr |   worst_fold |   sd_over_seeds | fpr_per_fold              |
|:-----------------------------------------------------------|--------------------:|------:|-------------:|----------------:|:--------------------------|
| Rung 3: learned on raw scores, clean training              |               99.64 |  0.52 |        99.17 |            0    | 0.95 / 0.42 / 0.45 / 0.29 |
| raw scores, clean + faked training                         |               99.34 |  0.8  |        98.38 |            0.07 | 1.17 / 1.10 / 0.67 / 0.33 |
| Rung 4: fixed conformal rule                               |               99.49 |  0.38 |        98.61 |            0.06 | 0.70 / 0.18 / 0.34 / 0.30 |
| learned on p-values, clean training                        |               99.31 |  0.88 |        98.12 |            0.14 | 1.77 / 1.15 / 0.38 / 0.25 |
| RUNG 5: learned on p-values, clean + faked training        |               98.91 |  1.17 |        96.84 |            0.12 | 2.15 / 1.63 / 0.64 / 0.33 |
| rung 5 with a boosted-tree rule in place of the linear one |               99.05 |  0.83 |        97.43 |            0.15 | 1.13 / 1.28 / 0.51 / 0.41 |

Recall on attack windows, by which views were faked. A and C were in rung 5's training; B and the two-view patterns were not:

| rule                                                       |   none |     A |     C |   B (held out) |   AB (held out) |   AC (held out) |   BC (held out) |
|:-----------------------------------------------------------|-------:|------:|------:|---------------:|----------------:|----------------:|----------------:|
| Rung 3: learned on raw scores, clean training              |  99.79 | 99.77 | 98.17 |          95.09 |           93.98 |           89.11 |           34.33 |
| raw scores, clean + faked training                         |  99.47 | 99.35 | 98.7  |          79.45 |           69.76 |           98.55 |           56.13 |
| Rung 4: fixed conformal rule                               |  99.36 | 99.2  | 98.05 |          95.06 |           91.69 |           97.77 |           85.91 |
| learned on p-values, clean training                        |  99.48 | 99.2  | 88.95 |          97.18 |           85.36 |           38.04 |           44.44 |
| RUNG 5: learned on p-values, clean + faked training        |  98.94 | 98.75 | 98.42 |          96.71 |           54.5  |           65.09 |           47.9  |
| rung 5 with a boosted-tree rule in place of the linear one |  98.91 | 98.78 | 98.39 |          88.28 |           77.55 |           98.24 |           72.2  |

The same for C2 alone, the class that depends most on the flow views:

| rule                                                       |      A |      C |     B |    AB |     AC |    BC |
|:-----------------------------------------------------------|-------:|-------:|------:|------:|-------:|------:|
| Rung 3: learned on raw scores, clean training              | 100    | 100    | 86.34 | 76.48 |  90.87 | 32.22 |
| raw scores, clean + faked training                         | 100    | 100    | 60.8  | 47.38 |  99.92 | 42.83 |
| Rung 4: fixed conformal rule                               | 100    | 100    | 83.74 | 67.8  | 100    | 77.81 |
| learned on p-values, clean training                        |  97.98 |  90.49 | 91.92 | 59.38 |  39.37 | 41.94 |
| RUNG 5: learned on p-values, clean + faked training        | 100    | 100    | 93.57 | 35.7  |  66.74 | 42.21 |
| rung 5 with a boosted-tree rule in place of the linear one | 100    | 100    | 80.91 | 52.77 | 100    | 64.93 |

Worst fold of the recall under each pattern, for rung 4 and rung 5:

| rule                                                       |     A |     C |     B |    AB |    AC |    BC |
|:-----------------------------------------------------------|------:|------:|------:|------:|------:|------:|
| Rung 4: fixed conformal rule                               | 97.4  | 95.21 | 91.77 | 89.16 | 94.77 | 62.72 |
| RUNG 5: learned on p-values, clean + faked training        | 95.21 | 95.12 | 91.83 | 12.74 | 31.18 |  9.89 |
| rung 5 with a boosted-tree rule in place of the linear one | 95.52 | 95.15 | 60.53 | 48.51 | 94.84 |  8.11 |

Share of attack windows both caught and named 'suspected evasion' (view C flags, view A passes, read off the same p-values):

| rule                                                |   none |     A |    C |    B |    AB |   AC |   BC |
|:----------------------------------------------------|-------:|------:|-----:|-----:|------:|-----:|-----:|
| Rung 4: fixed conformal rule                        |   9.17 | 91.42 | 0.02 | 9.17 | 91.46 | 0.05 |    0 |
| RUNG 5: learned on p-values, clean + faked training |   8.75 | 90.83 | 0.02 | 8.54 | 53.79 | 0.04 |    0 |

Weights the rule puts on each view's -log10(p):

| rule                                                |   A mean |   B mean |   C mean |   A sd |   B sd |   C sd |
|:----------------------------------------------------|---------:|---------:|---------:|-------:|-------:|-------:|
| learned on p-values, clean training                 |    1.731 |    1.927 |    2.766 |  0.871 |  0.359 |  0.644 |
| RUNG 5: learned on p-values, clean + faked training |    2.026 |    2.51  |    2.275 |  0.583 |  0.493 |  0.475 |

Attack windows available to fit each rule: median 266 per fold, plus two faked copies of each for the faked-view variants.

## Family 'network': AAD's MLP on views A and C, 1D-CNN on view B

Clean traffic, pooled over the four folds, mean over seeds:

| rule                                                       |   balanced_accuracy |   fpr |   worst_fold |   sd_over_seeds | fpr_per_fold              |
|:-----------------------------------------------------------|--------------------:|------:|-------------:|----------------:|:--------------------------|
| Rung 3: learned on raw scores, clean training              |               99.23 |  0.74 |        97.86 |            0.24 | 1.25 / 0.95 / 0.58 / 0.25 |
| raw scores, clean + faked training                         |               99.06 |  1.06 |        97.66 |            0.03 | 1.55 / 1.90 / 0.48 / 0.33 |
| Rung 4: fixed conformal rule                               |               99.34 |  0.66 |        98.32 |            0.15 | 1.23 / 0.54 / 0.62 / 0.33 |
| learned on p-values, clean training                        |               99.03 |  0.88 |        97.38 |            0.15 | 1.18 / 1.07 / 0.50 / 0.77 |
| RUNG 5: learned on p-values, clean + faked training        |               98.8  |  1.2  |        96.88 |            0.07 | 1.38 / 1.70 / 0.48 / 1.14 |
| rung 5 with a boosted-tree rule in place of the linear one |               98.79 |  1.17 |        96.87 |            0.07 | 1.41 / 1.33 / 0.50 / 1.34 |

Recall on attack windows, by which views were faked. A and C were in rung 5's training; B and the two-view patterns were not:

| rule                                                       |   none |     A |     C |   B (held out) |   AB (held out) |   AC (held out) |   BC (held out) |
|:-----------------------------------------------------------|-------:|------:|------:|---------------:|----------------:|----------------:|----------------:|
| Rung 3: learned on raw scores, clean training              |  99.18 | 98.94 | 98.61 |          96.76 |           93.82 |           93.87 |           55.45 |
| raw scores, clean + faked training                         |  99.16 | 99.12 | 98.98 |          89.17 |           71.63 |           98.25 |           69.92 |
| Rung 4: fixed conformal rule                               |  99.34 | 98.93 | 98.52 |          97.48 |           94.43 |           97.76 |           91.8  |
| learned on p-values, clean training                        |  98.92 | 98.43 | 97.98 |          97.3  |           87.11 |           30.89 |           38.75 |
| RUNG 5: learned on p-values, clean + faked training        |  98.74 | 98.65 | 98.5  |          81.9  |           52.31 |           60.93 |           48.42 |
| rung 5 with a boosted-tree rule in place of the linear one |  98.7  | 98.69 | 98.44 |          93.54 |           80.53 |           98.09 |           70.53 |

The same for C2 alone, the class that depends most on the flow views:

| rule                                                       |      A |      C |     B |    AB |     AC |    BC |
|:-----------------------------------------------------------|-------:|-------:|------:|------:|-------:|------:|
| Rung 3: learned on raw scores, clean training              | 100    |  99.81 | 91.97 | 79.63 |  95.04 | 41.49 |
| raw scores, clean + faked training                         | 100    | 100    | 75.56 | 48.47 |  99.35 | 52.14 |
| Rung 4: fixed conformal rule                               | 100    | 100    | 92.05 | 80.71 | 100    | 73.77 |
| learned on p-values, clean training                        |  97.73 |  99.35 | 95.26 | 71.81 |  31.87 | 34.81 |
| RUNG 5: learned on p-values, clean + faked training        | 100    | 100    | 79.93 | 39.56 |  63.54 | 39.73 |
| rung 5 with a boosted-tree rule in place of the linear one | 100    | 100    | 83.6  | 60.43 |  99.7  | 58.21 |

Worst fold of the recall under each pattern, for rung 4 and rung 5:

| rule                                                       |     A |     C |     B |    AB |    AC |    BC |
|:-----------------------------------------------------------|------:|------:|------:|------:|------:|------:|
| Rung 4: fixed conformal rule                               | 96.28 | 96.46 | 95.31 | 90.95 | 94.71 | 88.86 |
| RUNG 5: learned on p-values, clean + faked training        | 95.12 | 94.93 | 29.58 |  6.95 | 36.34 |  3.04 |
| rung 5 with a boosted-tree rule in place of the linear one | 95.18 | 94.96 | 84.54 | 51.21 | 94.93 |  2.19 |

Share of attack windows both caught and named 'suspected evasion' (view C flags, view A passes, read off the same p-values):

| rule                                                |   none |     A |    C |    B |    AB |   AC |   BC |
|:----------------------------------------------------|-------:|------:|-----:|-----:|------:|-----:|-----:|
| Rung 4: fixed conformal rule                        |   5.74 | 94.17 | 0.03 | 5.74 | 94.17 | 0.22 | 0.03 |
| RUNG 5: learned on p-values, clean + faked training |   5.47 | 93.86 | 0.03 | 4.18 | 51.81 | 0.22 | 0.02 |

Weights the rule puts on each view's -log10(p):

| rule                                                |   A mean |   B mean |   C mean |   A sd |   B sd |   C sd |
|:----------------------------------------------------|---------:|---------:|---------:|-------:|-------:|-------:|
| learned on p-values, clean training                 |    1.779 |    1.776 |    2.773 |  0.707 |  0.489 |  0.231 |
| RUNG 5: learned on p-values, clean + faked training |    1.966 |    2.553 |    2.167 |  0.825 |  0.856 |  0.539 |

Attack windows available to fit each rule: median 266 per fold, plus two faked copies of each for the faked-view variants.
