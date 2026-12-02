# Gotham, ladder rung 1: AAD's detector as published

42,505 windows, 56 features in one shared vector, 4 device-held-out folds, seeds [42, 7, 2026]. All figures are percentages on held-out devices.

Schedule: batch 64, up to 200 epochs, early-stopping patience 15. Median gradient steps before early stopping: MLP 27540, CNN 18225, LSTM 29970.

## As published: argmax per model, then OR

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               96.5  |    93.49 |  0.48 |         0.17 |
| CNN      |               95.78 |    91.86 |  0.31 |         0.91 |
| LSTM     |               93.85 |    91.99 |  4.29 |         2.64 |
| OR       |               96.88 |    98.22 |  4.45 |         1.38 |
| OR_NOVEL |               95.38 |    97.57 |  6.81 |         1.87 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           96.5  |        96.5  |       96.5  |            0.17 |
| MLP     | recall            |           93.49 |        93.49 |       93.49 |            0.39 |
| MLP     | fpr               |            0.48 |         0.48 |        0.48 |            0.07 |
| CNN     | balanced_accuracy |           95.78 |        95.78 |       95.78 |            0.91 |
| CNN     | recall            |           91.86 |        91.86 |       91.86 |            1.84 |
| CNN     | fpr               |            0.31 |         0.31 |        0.31 |            0.11 |
| LSTM    | balanced_accuracy |           93.85 |        93.85 |       93.85 |            2.64 |
| LSTM    | recall            |           91.99 |        91.99 |       91.99 |            2.6  |
| LSTM    | fpr               |            4.29 |         4.29 |        4.29 |            2.71 |
| OR      | balanced_accuracy |           96.88 |        96.88 |       96.88 |            1.38 |
| OR      | recall            |           98.22 |        98.22 |       98.22 |            0.08 |
| OR      | fpr               |            4.45 |         4.45 |        4.45 |            2.75 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.55 |        99.55 |       99.55 |            0.06 |
| OR      | recall_C2           |           93.84 |        93.84 |       93.84 |            0.42 |
| OR      | recall_BruteForce   |           97.3  |        97.3  |       97.3  |            0    |
| OR      | recall_DDoS         |          100    |       100    |      100    |            0    |
| OR      | recall_ToolTransfer |          100    |       100    |      100    |            0    |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      0 |               96.88 |    98.22 |  4.45 |          99.55 |       93.84 |                97.3 |           100 |                   100 |

## Budgeted: OR held to a 1% false-alarm budget on validation

Pooled over the four folds (each window tested once), mean over seeds:

| model    |   balanced_accuracy |   recall |   fpr |   sd_bal_acc |
|:---------|--------------------:|---------:|------:|-------------:|
| MLP      |               96.56 |    93.71 |  0.59 |         0.19 |
| CNN      |               97.32 |    95.24 |  0.61 |         1.19 |
| LSTM     |               86.44 |    73.43 |  0.54 |         6.59 |
| OR       |               98.63 |    98.34 |  1.09 |         0.06 |
| OR_NOVEL |               98    |    97.74 |  1.74 |         0.08 |

Per fold (mean over seeds), with the worst and best fold:

| model   | metric            |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:------------------|----------------:|-------------:|------------:|----------------:|
| MLP     | balanced_accuracy |           96.56 |        96.56 |       96.56 |            0.19 |
| MLP     | recall            |           93.71 |        93.71 |       93.71 |            0.47 |
| MLP     | fpr               |            0.59 |         0.59 |        0.59 |            0.09 |
| CNN     | balanced_accuracy |           97.32 |        97.32 |       97.32 |            1.19 |
| CNN     | recall            |           95.24 |        95.24 |       95.24 |            2.35 |
| CNN     | fpr               |            0.61 |         0.61 |        0.61 |            0.07 |
| LSTM    | balanced_accuracy |           86.44 |        86.44 |       86.44 |            6.59 |
| LSTM    | recall            |           73.43 |        73.43 |       73.43 |           13.15 |
| LSTM    | fpr               |            0.54 |         0.54 |        0.54 |            0.16 |
| OR      | balanced_accuracy |           98.63 |        98.63 |       98.63 |            0.06 |
| OR      | recall            |           98.34 |        98.34 |       98.34 |            0.19 |
| OR      | fpr               |            1.09 |         1.09 |        1.09 |            0.07 |

Recall per attack class, OR fusion:

| model   | metric              |   mean_of_folds |   worst_fold |   best_fold |   sd_over_seeds |
|:--------|:--------------------|----------------:|-------------:|------------:|----------------:|
| OR      | recall_Recon        |           99.55 |        99.55 |       99.55 |            0.06 |
| OR      | recall_C2           |           94.29 |        94.29 |       94.29 |            0.93 |
| OR      | recall_BruteForce   |           97.75 |        97.75 |       97.75 |            0.64 |
| OR      | recall_DDoS         |          100    |       100    |      100    |            0    |
| OR      | recall_ToolTransfer |          100    |       100    |      100    |            0    |

OR fusion per fold, mean over seeds:

|   fold |   balanced_accuracy |   recall |   fpr |   recall_Recon |   recall_C2 |   recall_BruteForce |   recall_DDoS |   recall_ToolTransfer |
|-------:|--------------------:|---------:|------:|---------------:|------------:|--------------------:|--------------:|----------------------:|
|      0 |               98.63 |    98.34 |  1.09 |          99.55 |       94.29 |               97.75 |           100 |                   100 |

Model fitting took 2439 s in total on CPU.
