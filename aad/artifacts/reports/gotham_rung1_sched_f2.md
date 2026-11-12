# Gotham, ladder rung 1: AAD's detector as published

42,505 windows, 56 features in one shared vector, 4 device-held-out folds, seeds [42, 7, 2026]. All figures are percentages on held-out devices.

Schedule: batch 64, up to 200 epochs, early-stopping patience 15. Median gradient steps before early stopping: MLP 25854, CNN 24186, LSTM 24603.

## As published: argmax per model, then OR

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               99.59 |    99.48 |  0.31 |         0.1  |
| CNN      |               99.51 |    99.14 |  0.12 |         0.19 |
| LSTM     |               90.75 |    87.17 |  5.68 |         5.45 |
| OR       |               96.96 |    99.65 |  5.74 |         1.17 |
| OR_NOVEL |               95.19 |    99.51 |  9.13 |         1.87 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           99.59 |        99.59 |       99.59 |            0.1  |
| MLP     | recall            |           99.48 |        99.48 |       99.48 |            0.08 |
| MLP     | fpr               |            0.31 |         0.31 |        0.31 |            0.15 |
| CNN     | balanced_accuracy |           99.51 |        99.51 |       99.51 |            0.19 |
| CNN     | recall            |           99.14 |        99.14 |       99.14 |            0.34 |
| CNN     | fpr               |            0.12 |         0.12 |        0.12 |            0.03 |
| LSTM    | balanced_accuracy |           90.75 |        90.75 |       90.75 |            5.45 |
| LSTM    | recall            |           87.17 |        87.17 |       87.17 |            8.59 |
| LSTM    | fpr               |            5.68 |         5.68 |        5.68 |            2.39 |
| OR      | balanced_accuracy |           96.96 |        96.96 |       96.96 |            1.17 |
| OR      | recall            |           99.65 |        99.65 |       99.65 |            0.05 |
| OR      | fpr               |            5.74 |         5.74 |        5.74 |            2.39 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |          100    |       100    |      100    |            0    |
| OR      | recall_C2           |           98.63 |        98.63 |       98.63 |            0    |
| OR      | recall_BruteForce   |          100    |       100    |      100    |            0    |
| OR      | recall_DDoS         |          100    |       100    |      100    |            0    |
| OR      | recall_ToolTransfer |           96.97 |        96.97 |       96.97 |            4.29 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      2 |               96.96 |    99.65 |  5.74 |            100 |       98.63 |                 100 |           100 |                 96.97 |

## Budgeted: OR held to a 1% false-alarm budget on validation

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               99.6  |    99.55 |  0.35 |         0.09 |
| CNN      |               99.58 |    99.41 |  0.24 |         0.17 |
| LSTM     |               83.16 |    66.87 |  0.55 |         9.4  |
| OR       |               99.42 |    99.72 |  0.88 |         0.11 |
| OR_NOVEL |               99.12 |    99.61 |  1.37 |         0.17 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           99.6  |        99.6  |       99.6  |            0.09 |
| MLP     | recall            |           99.55 |        99.55 |       99.55 |            0.18 |
| MLP     | fpr               |            0.35 |         0.35 |        0.35 |            0.06 |
| CNN     | balanced_accuracy |           99.58 |        99.58 |       99.58 |            0.17 |
| CNN     | recall            |           99.41 |        99.41 |       99.41 |            0.4  |
| CNN     | fpr               |            0.24 |         0.24 |        0.24 |            0.06 |
| LSTM    | balanced_accuracy |           83.16 |        83.16 |       83.16 |            9.4  |
| LSTM    | recall            |           66.87 |        66.87 |       66.87 |           18.91 |
| LSTM    | fpr               |            0.55 |         0.55 |        0.55 |            0.18 |
| OR      | balanced_accuracy |           99.42 |        99.42 |       99.42 |            0.11 |
| OR      | recall            |           99.72 |        99.72 |       99.72 |            0.18 |
| OR      | fpr               |            0.88 |         0.88 |        0.88 |            0.19 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |          100    |       100    |      100    |            0    |
| OR      | recall_C2           |           98.93 |        98.93 |       98.93 |            0.57 |
| OR      | recall_BruteForce   |          100    |       100    |      100    |            0    |
| OR      | recall_DDoS         |          100    |       100    |      100    |            0    |
| OR      | recall_ToolTransfer |           96.97 |        96.97 |       96.97 |            4.29 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      2 |               99.42 |    99.72 |  0.88 |            100 |       98.93 |                 100 |           100 |                 96.97 |

Model fitting took 2506 s in total on CPU.
