# Gotham, ladder rung 1: AAD's detector as published

42,505 windows, 56 features in one shared vector, 4 device-held-out folds, seeds [7, 42, 2026]. All figures are percentages on held-out devices.

Schedule: batch 64, up to 200 epochs, early-stopping patience 15. Median gradient steps before early stopping: MLP 25976, CNN 20450, LSTM 24334.

## As published: argmax per model, then OR

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               97.97 |    96.25 |  0.31 |         0.53 |
| CNN      |               97.4  |    94.99 |  0.18 |         0.16 |
| LSTM     |               92.49 |    89.97 |  4.99 |         2.47 |
| OR       |               96.32 |    97.71 |  5.06 |         1.73 |
| OR_NOVEL |               94.24 |    96.65 |  8.17 |         2.71 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           97.87 |        95.97 |       99.59 |            0.57 |
| MLP     | recall            |           96.06 |        92.3  |       99.48 |            1.12 |
| MLP     | fpr               |            0.31 |         0.48 |        0.11 |            0.07 |
| CNN     | balanced_accuracy |           97.27 |        94.59 |       99.51 |            0.18 |
| CNN     | recall            |           94.73 |        89.36 |       99.14 |            0.37 |
| CNN     | fpr               |            0.18 |         0.31 |        0.11 |            0.05 |
| LSTM    | balanced_accuracy |           92.31 |        90.75 |       93.85 |            2.57 |
| LSTM    | recall            |           89.56 |        85.57 |       93.51 |            3.05 |
| LSTM    | fpr               |            4.94 |         7.45 |        2.31 |            2.68 |
| OR      | balanced_accuracy |           96.27 |        95.28 |       96.96 |            1.71 |
| OR      | recall            |           97.56 |        92.92 |       99.65 |            0.96 |
| OR      | fpr               |            5.01 |         7.49 |        2.35 |            2.68 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.83 |        99.55 |      100    |            0.01 |
| OR      | recall_C2           |           85.85 |        67.58 |       98.63 |            4.58 |
| OR      | recall_BruteForce   |           99.32 |        97.3  |      100    |            0    |
| OR      | recall_DDoS         |           99    |        96    |      100    |            0    |
| OR      | recall_ToolTransfer |           98.32 |        96.3  |      100    |            1.51 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      0 |               96.88 |    98.22 |  4.45 |          99.55 |       93.84 |                97.3 |           100 |                100    |
|      1 |               95.28 |    92.92 |  2.35 |          99.8  |       67.58 |               100   |           100 |                100    |
|      2 |               96.96 |    99.65 |  5.74 |         100    |       98.63 |               100   |           100 |                 96.97 |
|      3 |               95.97 |    99.44 |  7.49 |          99.97 |       83.33 |               100   |            96 |                 96.3  |

## Budgeted: OR held to a 1% false-alarm budget on validation

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               98    |    96.41 |  0.41 |         0.56 |
| CNN      |               97.99 |    96.34 |  0.36 |         0.41 |
| LSTM     |               83.97 |    68.36 |  0.41 |         4.6  |
| OR       |               98.49 |    97.82 |  0.84 |         0.48 |
| OR_NOVEL |               97.74 |    96.82 |  1.33 |         0.72 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           97.91 |        96.08 |       99.6  |            0.61 |
| MLP     | recall            |           96.23 |        92.75 |       99.55 |            1.25 |
| MLP     | fpr               |            0.42 |         0.6  |        0.14 |            0.04 |
| CNN     | balanced_accuracy |           97.89 |        95.33 |       99.58 |            0.43 |
| CNN     | recall            |           96.14 |        91.09 |       99.41 |            0.88 |
| CNN     | fpr               |            0.36 |         0.61 |        0.18 |            0.02 |
| LSTM    | balanced_accuracy |           84.14 |        81.92 |       86.44 |            4.61 |
| LSTM    | recall            |           68.7  |        64.17 |       73.43 |            9.24 |
| LSTM    | fpr               |            0.42 |         0.55 |        0.26 |            0.07 |
| OR      | balanced_accuracy |           98.42 |        96.18 |       99.43 |            0.53 |
| OR      | recall            |           97.68 |        93.27 |       99.72 |            1.05 |
| OR      | fpr               |            0.85 |         1.09 |        0.52 |            0.08 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.84 |        99.55 |      100    |            0.04 |
| OR      | recall_C2           |           86.66 |        68.95 |       98.93 |            5.39 |
| OR      | recall_BruteForce   |           99.44 |        97.75 |      100    |            0.16 |
| OR      | recall_DDoS         |           98.67 |        94.67 |      100    |            0.85 |
| OR      | recall_ToolTransfer |           98.78 |        96.97 |      100    |            1.73 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      0 |               98.63 |    98.34 |  1.09 |          99.55 |       94.29 |               97.75 |        100    |                100    |
|      1 |               96.18 |    93.27 |  0.91 |          99.9  |       68.95 |              100    |        100    |                100    |
|      2 |               99.42 |    99.72 |  0.88 |         100    |       98.93 |              100    |        100    |                 96.97 |
|      3 |               99.43 |    99.39 |  0.52 |          99.92 |       84.44 |              100    |         94.67 |                 98.15 |

Model fitting took 9788 s in total on CPU.
