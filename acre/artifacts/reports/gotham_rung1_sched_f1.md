# Gotham, ladder rung 1: AAD's detector as published

42,505 windows, 56 features in one shared vector, 4 device-held-out folds, seeds [42, 7, 2026]. All figures are percentages on held-out devices.

Schedule: batch 64, up to 200 epochs, early-stopping patience 15. Median gradient steps before early stopping: MLP 24461, CNN 20852, LSTM 23659.

## As published: argmax per model, then OR

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               95.97 |    92.3  |  0.36 |         2.12 |
| CNN      |               94.59 |    89.36 |  0.19 |         0.06 |
| LSTM     |               91.63 |    85.57 |  2.31 |         1.44 |
| OR       |               95.28 |    92.92 |  2.35 |         2.22 |
| OR_NOVEL |               93.13 |    90.26 |  3.99 |         3.21 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           95.97 |        95.97 |       95.97 |            2.12 |
| MLP     | recall            |           92.3  |        92.3  |       92.3  |            4.14 |
| MLP     | fpr               |            0.36 |         0.36 |        0.36 |            0.13 |
| CNN     | balanced_accuracy |           94.59 |        94.59 |       94.59 |            0.06 |
| CNN     | recall            |           89.36 |        89.36 |       89.36 |            0.2  |
| CNN     | fpr               |            0.19 |         0.19 |        0.19 |            0.09 |
| LSTM    | balanced_accuracy |           91.63 |        91.63 |       91.63 |            1.44 |
| LSTM    | recall            |           85.57 |        85.57 |       85.57 |            2.44 |
| LSTM    | fpr               |            2.31 |         2.31 |        2.31 |            0.89 |
| OR      | balanced_accuracy |           95.28 |        95.28 |       95.28 |            2.22 |
| OR      | recall            |           92.92 |        92.92 |       92.92 |            3.84 |
| OR      | fpr               |            2.35 |         2.35 |        2.35 |            0.9  |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.8  |        99.8  |       99.8  |            0.14 |
| OR      | recall_C2           |           67.58 |        67.58 |       67.58 |           18.09 |
| OR      | recall_BruteForce   |          100    |       100    |      100    |            0    |
| OR      | recall_DDoS         |          100    |       100    |      100    |            0    |
| OR      | recall_ToolTransfer |          100    |       100    |      100    |            0    |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      1 |               95.28 |    92.92 |  2.35 |           99.8 |       67.58 |                 100 |           100 |                   100 |

## Budgeted: OR held to a 1% false-alarm budget on validation

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               96.08 |    92.75 |  0.6  |         2.24 |
| CNN      |               95.33 |    91.09 |  0.42 |         0.84 |
| LSTM     |               85.03 |    70.32 |  0.26 |         4.43 |
| OR       |               96.18 |    93.27 |  0.91 |         2.11 |
| OR_NOVEL |               94.62 |    90.76 |  1.51 |         2.94 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           96.08 |        96.08 |       96.08 |            2.24 |
| MLP     | recall            |           92.75 |        92.75 |       92.75 |            4.58 |
| MLP     | fpr               |            0.6  |         0.6  |        0.6  |            0.14 |
| CNN     | balanced_accuracy |           95.33 |        95.33 |       95.33 |            0.84 |
| CNN     | recall            |           91.09 |        91.09 |       91.09 |            1.8  |
| CNN     | fpr               |            0.42 |         0.42 |        0.42 |            0.13 |
| LSTM    | balanced_accuracy |           85.03 |        85.03 |       85.03 |            4.43 |
| LSTM    | recall            |           70.32 |        70.32 |       70.32 |            8.9  |
| LSTM    | fpr               |            0.26 |         0.26 |        0.26 |            0.04 |
| OR      | balanced_accuracy |           96.18 |        96.18 |       96.18 |            2.11 |
| OR      | recall            |           93.27 |        93.27 |       93.27 |            4.27 |
| OR      | fpr               |            0.91 |         0.91 |        0.91 |            0.14 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.9  |        99.9  |       99.9  |            0.14 |
| OR      | recall_C2           |           68.95 |        68.95 |       68.95 |           19.7  |
| OR      | recall_BruteForce   |          100    |       100    |      100    |            0    |
| OR      | recall_DDoS         |          100    |       100    |      100    |            0    |
| OR      | recall_ToolTransfer |          100    |       100    |      100    |            0    |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      1 |               96.18 |    93.27 |  0.91 |           99.9 |       68.95 |                 100 |           100 |                   100 |

Model fitting took 2606 s in total on CPU.
