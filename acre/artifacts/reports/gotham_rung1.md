# Gotham, ladder rung 1: AAD's detector as published

42,505 windows, 56 features in one shared vector, 4 device-held-out folds, seeds [42, 7, 2026]. All figures are percentages on held-out devices.

## As published: argmax per model, then OR

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               81.72 |    70.21 |  6.77 |         5.89 |
| CNN      |               72.71 |    51.84 |  6.42 |         5.31 |
| LSTM     |               63.75 |    50.61 | 23.1  |         1.72 |
| OR       |               77.87 |    83.54 | 27.8  |         1.82 |
| OR_NOVEL |               75.09 |    90.37 | 40.18 |         3.65 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           82.12 |        67.68 |       95.57 |            5.07 |
| MLP     | recall            |           70.69 |        42.38 |       93.55 |            7.46 |
| MLP     | fpr               |            6.46 |        12.65 |        2.42 |            2.8  |
| CNN     | balanced_accuracy |           71.92 |        68.53 |       79.7  |            4.64 |
| CNN     | recall            |           49.99 |        41.7  |       69.77 |            7.37 |
| CNN     | fpr               |            6.16 |        10.37 |        2.09 |            1.93 |
| LSTM    | balanced_accuracy |           64.14 |        59.61 |       68.18 |            1.22 |
| LSTM    | recall            |           51.26 |        43.89 |       59.75 |            7.75 |
| LSTM    | fpr               |           22.97 |        40.53 |       14.96 |            8.83 |
| OR      | balanced_accuracy |           78.14 |        61.8  |       88.52 |            1.85 |
| OR      | recall            |           83.71 |        64.68 |       97.34 |            8.92 |
| OR      | fpr               |           27.43 |        41.07 |       19.74 |            7.74 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           84.62 |        67.37 |       98.32 |           11.15 |
| OR      | recall_C2           |           71.79 |        44.75 |       94.29 |            5.04 |
| OR      | recall_BruteForce   |           93.9  |        81.01 |       99.57 |            2.05 |
| OR      | recall_DDoS         |           92.51 |        90.58 |       94.87 |            5.25 |
| OR      | recall_ToolTransfer |           90.74 |        72.73 |      100    |            9.22 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      0 |               88.52 |    97.34 | 20.3  |          98.32 |       94.29 |               97.3  |         93.94 |                100    |
|      1 |               61.8  |    64.68 | 41.07 |          67.37 |       44.75 |               81.01 |         90.58 |                 72.73 |
|      2 |               85.81 |    91.36 | 19.74 |          92.43 |       84.78 |               99.57 |         94.87 |                 93.94 |
|      3 |               76.43 |    81.45 | 28.6  |          80.36 |       63.33 |               97.72 |         90.67 |                 96.3  |

## Budgeted: OR held to a 1% false-alarm budget on validation

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               74.11 |    48.51 |  0.3  |         7.88 |
| CNN      |               63.74 |    27.8  |  0.32 |         1.3  |
| LSTM     |               60.04 |    21.1  |  1.03 |         1.06 |
| OR       |               75.66 |    52.61 |  1.3  |         6.73 |
| OR_NOVEL |               78.48 |    59.1  |  2.13 |         2.06 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           74.29 |        62.53 |       82    |            7.27 |
| MLP     | recall            |           48.88 |        25.24 |       64.38 |           14.57 |
| MLP     | fpr               |            0.31 |         0.42 |        0.18 |            0.03 |
| CNN     | balanced_accuracy |           63.62 |        61.9  |       65.13 |            1.22 |
| CNN     | recall            |           27.55 |        24    |       30.53 |            2.44 |
| CNN     | fpr               |            0.32 |         0.41 |        0.2  |            0.02 |
| LSTM    | balanced_accuracy |           60.14 |        58.48 |       62    |            1.18 |
| LSTM    | recall            |           21.31 |        17.07 |       25.83 |            2.13 |
| LSTM    | fpr               |            1.03 |         1.84 |        0.12 |            0.39 |
| OR      | balanced_accuracy |           75.8  |        63.78 |       83.04 |            6.27 |
| OR      | recall            |           52.91 |        27.85 |       68.36 |           12.15 |
| OR      | fpr               |            1.31 |         2.28 |        0.29 |            0.41 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           53.23 |        24.62 |       70.88 |           16.77 |
| OR      | recall_C2           |           40.51 |        17.2  |       54.95 |            2.12 |
| OR      | recall_BruteForce   |           86.38 |        62.45 |       96.4  |            3.24 |
| OR      | recall_DDoS         |           77.12 |        68.12 |       84.67 |            2.68 |
| OR      | recall_ToolTransfer |           19.91 |        12.96 |       30.3  |            3.46 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      0 |               82.12 |    65.01 |  0.78 |          70.88 |       35.44 |               96.4  |         78.79 |                 30.3  |
|      1 |               63.78 |    27.85 |  0.29 |          24.62 |       17.2  |               62.45 |         68.12 |                 18.18 |
|      2 |               83.04 |    68.36 |  2.28 |          70.32 |       54.95 |               94.44 |         76.92 |                 18.18 |
|      3 |               74.28 |    50.43 |  1.88 |          47.08 |       54.44 |               92.24 |         84.67 |                 12.96 |

Total training time 1332 s on CPU.
