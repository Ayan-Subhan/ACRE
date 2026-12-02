# Gotham, ladder rung 2: the same networks, a learned fusion rule

Base models: rung 1 run `sched` (batch 64, up to 200 epochs, early-stopping patience 15). Meta-learner: logistic regression on three logits, fitted on **val** rows (median 6,282 rows, 266 attacks). Every row below is at a 1% benign false-alarm budget set off the test devices. 4 device-held-out folds, seeds [7, 42, 2026], percentages.

## Pooled over the four folds, mean over seeds

| rule                            |   balanced_accuracy |   recall |   fpr |   sd_over_seeds |
|:--------------------------------|--------------------:|---------:|------:|----------------:|
| Rung 2: learned meta-learner    |               98.29 |    97.48 |  0.9  |            0.47 |
| Rung 1: OR fusion               |               98.49 |    97.84 |  0.85 |            0.48 |
| mean of the three probabilities |               98.3  |    97.42 |  0.83 |            0.4  |
| MLP alone                       |               98.31 |    97.39 |  0.77 |            0.56 |
| CNN alone                       |               98.25 |    97.3  |  0.8  |            0.46 |
| LSTM alone                      |               87.65 |    76.12 |  0.81 |            4.57 |
| Rung 2, novel test rows only    |               97.43 |    96.31 |  1.44 |            0.68 |
| Rung 1, novel test rows only    |               97.75 |    96.85 |  1.36 |            0.72 |

## Per fold, mean over seeds

| rule   | metric              |   fold 0 |   fold 1 |   fold 2 |   fold 3 |   worst |
|:-------|:--------------------|---------:|---------:|---------:|---------:|--------:|
| Rung 2 | balanced_accuracy   |    97.03 |    97.04 |    99.62 |    99.23 |   97.03 |
| Rung 2 | recall              |    95.18 |    95.14 |    99.86 |    99.25 |   95.14 |
| Rung 2 | fpr                 |     1.13 |     1.05 |     0.61 |     0.78 |    1.13 |
| Rung 2 | recall_Recon        |    95.34 |    99.95 |   100    |   100    |   95.34 |
| Rung 2 | recall_C2           |    93.24 |    77.78 |    99.39 |    84.44 |   77.78 |
| Rung 2 | recall_BruteForce   |    97.3  |   100    |   100    |   100    |   97.3  |
| Rung 2 | recall_DDoS         |   100    |   100    |   100    |    88    |   88    |
| Rung 2 | recall_ToolTransfer |   100    |    93.94 |   100    |   100    |   93.94 |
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

|      |   intercept |   mlp |    cnn |   lstm |
|:-----|------------:|------:|-------:|-------:|
| mean |       0.139 | 1.231 |  0.189 | -0.172 |
| std  |       1.146 | 0.402 |  0.351 |  0.362 |
| min  |      -2.271 | 0.618 | -0.423 | -0.964 |
| max  |       2.378 | 1.871 |  0.781 |  0.308 |

## Are the meta-learner's fitting rows as hard as the test rows?

Each base model at its own 0.5 cut, on the rows the meta-learner was fitted to and on the test devices. A large gap means the meta-learner learned from outputs more confident than the ones it is asked to fuse.

| model   |   fit_recall_at_0.5 |   test_recall_at_0.5 |   fit_fpr_at_0.5 |   test_fpr_at_0.5 |
|:--------|--------------------:|---------------------:|-----------------:|------------------:|
| MLP     |               99.5  |                96.06 |             0.35 |              0.31 |
| CNN     |               96.91 |                94.73 |             0.23 |              0.18 |
| LSTM    |               88.8  |                89.56 |             5.13 |              4.94 |
