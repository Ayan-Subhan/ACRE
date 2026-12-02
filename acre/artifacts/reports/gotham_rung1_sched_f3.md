# Gotham, ladder rung 1: AAD's detector as published

42,505 windows, 56 features in one shared vector, 4 device-held-out folds, seeds [42, 7, 2026]. All figures are percentages on held-out devices.

Schedule: batch 64, up to 200 epochs, early-stopping patience 15. Median gradient steps before early stopping: MLP 25976, CNN 20246, LSTM 24066.

## As published: argmax per model, then OR

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               99.43 |    98.97 |  0.11 |         0.03 |
| CNN      |               99.22 |    98.55 |  0.11 |         0.13 |
| LSTM     |               93.03 |    93.51 |  7.45 |         3.19 |
| OR       |               95.97 |    99.44 |  7.49 |         2.89 |
| OR_NOVEL |               93.55 |    99.13 | 12.03 |         4.66 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           99.43 |        99.43 |       99.43 |            0.03 |
| MLP     | recall            |           98.97 |        98.97 |       98.97 |            0.03 |
| MLP     | fpr               |            0.11 |         0.11 |        0.11 |            0.03 |
| CNN     | balanced_accuracy |           99.22 |        99.22 |       99.22 |            0.13 |
| CNN     | recall            |           98.55 |        98.55 |       98.55 |            0.26 |
| CNN     | fpr               |            0.11 |         0.11 |        0.11 |            0.05 |
| LSTM    | balanced_accuracy |           93.03 |        93.03 |       93.03 |            3.19 |
| LSTM    | recall            |           93.51 |        93.51 |       93.51 |            0.74 |
| LSTM    | fpr               |            7.45 |         7.45 |        7.45 |            5.74 |
| OR      | balanced_accuracy |           95.97 |        95.97 |       95.97 |            2.89 |
| OR      | recall            |           99.44 |        99.44 |       99.44 |            0.06 |
| OR      | fpr               |            7.49 |         7.49 |        7.49 |            5.74 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.97 |        99.97 |       99.97 |            0.04 |
| OR      | recall_C2           |           83.33 |        83.33 |       83.33 |            0    |
| OR      | recall_BruteForce   |          100    |       100    |      100    |            0    |
| OR      | recall_DDoS         |           96    |        96    |       96    |            0    |
| OR      | recall_ToolTransfer |           96.3  |        96.3  |       96.3  |            2.62 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      3 |               95.97 |    99.44 |  7.49 |          99.97 |       83.33 |                 100 |            96 |                  96.3 |

## Budgeted: OR held to a 1% false-alarm budget on validation

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               99.39 |    98.93 |  0.14 |         0.04 |
| CNN      |               99.32 |    98.83 |  0.18 |         0.12 |
| LSTM     |               81.92 |    64.17 |  0.32 |         5.09 |
| OR       |               99.43 |    99.39 |  0.52 |         0.01 |
| OR_NOVEL |               99.12 |    99.05 |  0.82 |         0.02 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           99.39 |        99.39 |       99.39 |            0.04 |
| MLP     | recall            |           98.93 |        98.93 |       98.93 |            0.09 |
| MLP     | fpr               |            0.14 |         0.14 |        0.14 |            0.05 |
| CNN     | balanced_accuracy |           99.32 |        99.32 |       99.32 |            0.12 |
| CNN     | recall            |           98.83 |        98.83 |       98.83 |            0.26 |
| CNN     | fpr               |            0.18 |         0.18 |        0.18 |            0.04 |
| LSTM    | balanced_accuracy |           81.92 |        81.92 |       81.92 |            5.09 |
| LSTM    | recall            |           64.17 |        64.17 |       64.17 |           10.2  |
| LSTM    | fpr               |            0.32 |         0.32 |        0.32 |            0.03 |
| OR      | balanced_accuracy |           99.43 |        99.43 |       99.43 |            0.01 |
| OR      | recall            |           99.39 |        99.39 |       99.39 |            0.07 |
| OR      | fpr               |            0.52 |         0.52 |        0.52 |            0.05 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.92 |        99.92 |       99.92 |            0.07 |
| OR      | recall_C2           |           84.44 |        84.44 |       84.44 |            1.57 |
| OR      | recall_BruteForce   |          100    |       100    |      100    |            0    |
| OR      | recall_DDoS         |           94.67 |        94.67 |       94.67 |            3.4  |
| OR      | recall_ToolTransfer |           98.15 |        98.15 |       98.15 |            2.62 |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      3 |               99.43 |    99.39 |  0.52 |          99.92 |       84.44 |                 100 |         94.67 |                 98.15 |

Model fitting took 2238 s in total on CPU.
