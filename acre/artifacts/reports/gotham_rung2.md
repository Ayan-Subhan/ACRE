# Gotham, ladder rung 2: the same networks, a learned fusion rule

Base models: rung 1 run `as configured` (as configured: batch 1024, patience 4). Meta-learner: logistic regression on three logits, fitted on **val** rows (median 6,282 rows, 266 attacks). Every row below is at a 1% benign false-alarm budget set off the test devices. 4 device-held-out folds, seeds [7, 42, 2026], percentages.

## Pooled over the four folds, mean over seeds

| rule                            |   balanced_accuracy |   recall |   fpr |   sd_over_seeds |
|:--------------------------------|--------------------:|---------:|------:|----------------:|
| Rung 2: learned meta-learner    |               79.21 |    59.17 |  0.76 |            6.7  |
| Rung 1: OR fusion               |               76.19 |    53.7  |  1.32 |            6.15 |
| mean of the three probabilities |               69.49 |    39.56 |  0.57 |            1.46 |
| MLP alone                       |               76.76 |    54.2  |  0.68 |            8.16 |
| CNN alone                       |               66.01 |    32.68 |  0.65 |            1.59 |
| LSTM alone                      |               60.22 |    21.85 |  1.41 |            0.79 |
| Rung 2, novel test rows only    |               82.26 |    65.74 |  1.22 |            4    |
| Rung 1, novel test rows only    |               78.57 |    59.31 |  2.17 |            2.03 |

## Per fold, mean over seeds

| rule   | metric              |   fold 0 |   fold 1 |   fold 2 |   fold 3 |   worst |
|:-------|:--------------------|---------:|---------:|---------:|---------:|--------:|
| Rung 2 | balanced_accuracy   |    92.74 |    63.37 |    84.84 |    76.63 |   63.37 |
| Rung 2 | recall              |    86.54 |    27.13 |    70.68 |    53.89 |   27.13 |
| Rung 2 | fpr                 |     1.06 |     0.39 |     0.99 |     0.64 |    1.06 |
| Rung 2 | recall_Recon        |    87.36 |    25.48 |    77.35 |    51.09 |   25.48 |
| Rung 2 | recall_C2           |    81.98 |    12.79 |    43.07 |    55.56 |   12.79 |
| Rung 2 | recall_BruteForce   |    96.85 |    62.45 |    94.44 |    93.15 |   62.45 |
| Rung 2 | recall_DDoS         |    86.36 |    64.49 |    82.05 |    72    |   64.49 |
| Rung 2 | recall_ToolTransfer |    54.55 |     3.03 |    42.42 |    37.04 |    3.03 |
| Rung 1 | balanced_accuracy   |    84.21 |    63.81 |    83.02 |    74.36 |   63.81 |
| Rung 1 | recall              |    69.23 |    27.91 |    68.36 |    50.64 |   27.91 |
| Rung 1 | fpr                 |     0.81 |     0.29 |     2.31 |     1.92 |    2.31 |
| Rung 1 | recall_Recon        |    76.95 |    24.72 |    70.32 |    47.27 |   24.72 |
| Rung 1 | recall_C2           |    35.59 |    17.2  |    54.95 |    54.44 |   17.2  |
| Rung 1 | recall_BruteForce   |    96.4  |    62.45 |    94.44 |    92.69 |   62.45 |
| Rung 1 | recall_DDoS         |    78.79 |    68.12 |    76.92 |    84.67 |   68.12 |
| Rung 1 | recall_ToolTransfer |    30.3  |    18.18 |    18.18 |    14.81 |   14.81 |

## What the meta-learner learned

Mean coefficient on each model's logit (a larger weight means more trust):

|      |   intercept |    mlp |    cnn |   lstm |
|:-----|------------:|-------:|-------:|-------:|
| mean |      -0.529 |  1.063 | -0.489 |  0.494 |
| std  |       0.9   |  1.441 |  1.883 |  1.557 |
| min  |      -2.126 | -1.706 | -3.101 | -1.571 |
| max  |       0.227 |  2.797 |  3.022 |  2.826 |

## Are the meta-learner's fitting rows as hard as the test rows?

Each base model at its own 0.5 cut, on the rows the meta-learner was fitted to and on the test devices. A large gap means the meta-learner learned from outputs more confident than the ones it is asked to fuse.

| model   |   fit_recall_at_0.5 |   test_recall_at_0.5 |   fit_fpr_at_0.5 |   test_fpr_at_0.5 |
|:--------|--------------------:|---------------------:|-----------------:|------------------:|
| MLP     |               73.65 |                70.69 |             7.64 |              6.46 |
| CNN     |               48.79 |                49.99 |             7.81 |              6.16 |
| LSTM    |               54.37 |                51.26 |            24.2  |             22.97 |
