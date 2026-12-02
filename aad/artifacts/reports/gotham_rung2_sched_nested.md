# Gotham, ladder rung 2: the same networks, a learned fusion rule

Base models: rung 1 run `sched` (batch 64, up to 200 epochs, early-stopping patience 15). Meta-learner: logistic regression on three logits, fitted on **nested** rows (median 32,020 rows, 3,434 attacks). Every row below is at a 1% benign false-alarm budget set off the test devices. 4 device-held-out folds, seeds [7, 42, 2026], percentages.

## Pooled over the four folds, mean over seeds

| rule                            |   balanced_accuracy |   recall |   fpr |   sd_over_seeds |
|:--------------------------------|--------------------:|---------:|------:|----------------:|
| Rung 2: learned meta-learner    |               98.12 |    96.86 |  0.62 |            0.46 |
| Rung 1: OR fusion               |               98.49 |    97.84 |  0.85 |            0.48 |
| mean of the three probabilities |               98.3  |    97.42 |  0.83 |            0.4  |
| MLP alone                       |               98.31 |    97.39 |  0.77 |            0.56 |
| CNN alone                       |               98.25 |    97.3  |  0.8  |            0.46 |
| LSTM alone                      |               87.65 |    76.12 |  0.81 |            4.57 |
| Rung 2, novel test rows only    |               97.21 |    95.39 |  0.97 |            0.69 |
| Rung 1, novel test rows only    |               97.75 |    96.85 |  1.36 |            0.72 |

## Per fold, mean over seeds

| rule   | metric              |   fold 0 |   fold 1 |   fold 2 |   fold 3 |   worst |
|:-------|:--------------------|---------:|---------:|---------:|---------:|--------:|
| Rung 2 | balanced_accuracy   |    97.24 |    95.98 |    99.55 |    99.38 |   95.98 |
| Rung 2 | recall              |    95.09 |    92.95 |    99.83 |    98.97 |   92.95 |
| Rung 2 | fpr                 |     0.6  |     0.98 |     0.72 |     0.22 |    0.98 |
| Rung 2 | recall_Recon        |    95.24 |    99.95 |   100    |    99.71 |   95.24 |
| Rung 2 | recall_C2           |    92.94 |    67.43 |    99.24 |    81.11 |   67.43 |
| Rung 2 | recall_BruteForce   |    97.75 |   100    |   100    |    99.54 |   97.75 |
| Rung 2 | recall_DDoS         |   100    |   100    |   100    |    91.33 |   91.33 |
| Rung 2 | recall_ToolTransfer |   100    |    96.97 |   100    |    96.3  |   96.3  |
| Rung 1 | balanced_accuracy   |    98.65 |    96.19 |    99.41 |    99.43 |   96.19 |
| Rung 1 | recall              |    98.4  |    93.31 |    99.72 |    99.39 |   93.31 |
| Rung 1 | fpr                 |     1.1  |     0.93 |     0.89 |     0.54 |    1.1  |
| Rung 1 | recall_Recon        |    99.59 |    99.9  |   100    |    99.92 |   99.59 |
| Rung 1 | recall_C2           |    94.44 |    69.1  |    98.93 |    84.44 |   69.1  |
| Rung 1 | recall_BruteForce   |    97.75 |   100    |   100    |   100    |   97.75 |
| Rung 1 | recall_DDoS         |   100    |   100    |   100    |    94.67 |   94.67 |
| Rung 1 | recall_ToolTransfer |   100    |   100    |    96.97 |    98.15 |   96.97 |

## What the meta-learner learned

Mean coefficient on each model's logit (a larger weight means more trust):

|      |   intercept |    mlp |   cnn |   lstm |
|:-----|------------:|-------:|------:|-------:|
| mean |       1.773 |  0.238 | 0.6   | -0.008 |
| std  |       0.352 |  0.17  | 0.152 |  0.137 |
| min  |       1.275 | -0.071 | 0.389 | -0.243 |
| max  |       2.469 |  0.479 | 0.858 |  0.209 |

## Are the meta-learner's fitting rows as hard as the test rows?

Each base model at its own 0.5 cut, on the rows the meta-learner was fitted to and on the test devices. A large gap means the meta-learner learned from outputs more confident than the ones it is asked to fuse.

| model   |   fit_recall_at_0.5 |   test_recall_at_0.5 |   fit_fpr_at_0.5 |   test_fpr_at_0.5 |
|:--------|--------------------:|---------------------:|-----------------:|------------------:|
| MLP     |               93.93 |                96.06 |             0.72 |              0.31 |
| CNN     |               94.76 |                94.73 |             0.35 |              0.18 |
| LSTM    |               84.87 |                89.56 |             5.04 |              4.94 |
