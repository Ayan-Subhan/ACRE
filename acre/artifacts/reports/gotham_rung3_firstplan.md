# Gotham: the first plan's view models, and rung 3 on them

LightGBM on view A, a Transformer on view B, and a graph neural network on view C (scripts/29), trained on the rows, folds, and seeds of scripts/26, so the model is the only change. Percentages on held-out devices at the 1% budget, 4 folds, 3 seeds.

## Each view model on its own

| view   | model                       |   runs |   balanced accuracy |   recall |   FPR |   worst fold | FPR per fold              |
|:-------|:----------------------------|-------:|--------------------:|---------:|------:|-------------:|:--------------------------|
| A      | LightGBM (first plan)       |     12 |               98.69 |    98.12 |  0.75 |        98.02 | 1.48 / 0.39 / 1.02 / 0.24 |
| A      | boosted trees (stand-in)    |     12 |               98.74 |    98.22 |  0.74 |        97.76 | 1.47 / 0.28 / 1.01 / 0.32 |
| A      | AAD's MLP                   |     12 |               98.77 |    98.44 |  0.9  |        97.15 | 2.12 / 0.39 / 0.97 / 0.25 |
| B      | Transformer (first plan)    |     12 |               97.94 |    98.18 |  2.3  |        96.14 | 2.83 / 0.88 / 4.74 / 1.21 |
| B      | 1D-CNN (stand-in)           |     12 |               98.77 |    98.42 |  0.88 |        97.01 | 0.88 / 2.00 / 0.34 / 0.30 |
| C      | GNN, all edges (first plan) |     12 |               94.99 |    93.99 |  4.02 |        90.81 | 4.39 / 4.09 / 1.56 / 5.55 |
| C      | GNN without 'same' edges    |     12 |               94.2  |    89.54 |  1.14 |        90.65 | 0.95 / 0.87 / 0.90 / 1.73 |
| C      | GNN without 'prev' edges    |     12 |               94.07 |    91.59 |  3.44 |        90.35 | 2.72 / 3.75 / 1.50 / 5.30 |
| C      | GNN without any edge        |     12 |               97.88 |    96.49 |  0.73 |        95.34 | 1.05 / 0.90 / 0.71 / 0.32 |
| C      | boosted trees (stand-in)    |     12 |               98.77 |    97.94 |  0.4  |        96.68 | 0.33 / 0.58 / 0.43 / 0.28 |
| C      | AAD's MLP                   |     12 |               97.86 |    96.42 |  0.7  |        95.45 | 1.03 / 0.95 / 0.56 / 0.29 |

## Rung 3 (learned rule on raw scores), one model swapped at a time

| models                                                                                 | rule         |   balanced accuracy |   recall |   FPR |   worst fold |
|:---------------------------------------------------------------------------------------|:-------------|--------------------:|---------:|------:|-------------:|
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  | rung 3       |               99.65 |    99.79 |  0.49 |        99.23 |
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  | view A alone |               98.73 |    98.2  |  0.74 |        97.67 |
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  | view B alone |               98.87 |    98.79 |  1.05 |        97.65 |
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  | view C alone |               98.78 |    97.96 |  0.4  |        96.65 |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          | rung 3       |               99.64 |    99.77 |  0.49 |        99.21 |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          | view A alone |               98.68 |    98.06 |  0.71 |        98.06 |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          | view B alone |               98.87 |    98.79 |  1.05 |        97.65 |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          | view C alone |               98.78 |    97.96 |  0.4  |        96.65 |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   | rung 3       |               99.47 |    99.72 |  0.78 |        98.85 |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   | view A alone |               98.68 |    98.06 |  0.71 |        98.06 |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   | view B alone |               98.33 |    98.54 |  1.87 |        96.9  |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   | view C alone |               98.78 |    97.96 |  0.4  |        96.65 |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) | rung 3       |               98.22 |    99.27 |  2.82 |        96.92 |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) | view A alone |               98.68 |    98.06 |  0.71 |        98.06 |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) | view B alone |               98.33 |    98.54 |  1.87 |        96.9  |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) | view C alone |               94.99 |    94.01 |  4.03 |        90.79 |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              | rung 3       |               98.98 |    99.19 |  1.22 |        97.38 |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              | view A alone |               98.68 |    98.06 |  0.71 |        98.06 |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              | view B alone |               98.33 |    98.54 |  1.87 |        96.9  |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              | view C alone |               94.19 |    89.58 |  1.2  |        90.63 |

## Recall per attack class, rung 3 (mean of folds and seeds, and the worst fold)

| models                                                                                 |   Recon |   Recon worst |     C2 |   C2 worst |   BruteForce |   BruteForce worst |   DDoS |   DDoS worst |   ToolTransfer |   ToolTransfer worst |
|:---------------------------------------------------------------------------------------|--------:|--------------:|-------:|-----------:|-------------:|-------------------:|-------:|-------------:|---------------:|---------------------:|
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  |   99.74 |         98.96 | 100    |     100    |          100 |                100 |  99.17 |        96.67 |            100 |                  100 |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          |   99.73 |         98.91 | 100    |     100    |          100 |                100 |  98.83 |        95.33 |            100 |                  100 |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   |   99.76 |         99.05 | 100    |     100    |          100 |                100 |  97.17 |        88.67 |            100 |                  100 |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) |   98.95 |         95.79 |  99.89 |      99.55 |          100 |                100 |  99.64 |        98.55 |            100 |                  100 |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              |   98.95 |         95.79 |  99.59 |      98.35 |          100 |                100 |  99.09 |        96.38 |            100 |                  100 |

## Probe: recall on attack windows after a view's verdict is replaced with a benign window's

| models                                                                                 |   none |     A |     B |    AB |     C |
|:---------------------------------------------------------------------------------------|-------:|------:|------:|------:|------:|
| scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)  |  99.79 | 99.69 | 95.88 | 94.01 | 98.15 |
| LightGBM on view A, 1D-CNN on view B, boosted trees on view C                          |  99.77 | 99.65 | 95.41 | 93.95 | 98.17 |
| LightGBM on view A, a Transformer on view B, boosted trees on view C                   |  99.74 | 99.23 | 96.39 | 94.69 | 97.03 |
| LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models) |  99.23 | 99.09 | 91.4  | 87.38 | 97.62 |
| ablation: the first plan's models, GNN without cross-capture 'same' edges              |  99.15 | 96.76 | 90.96 | 86.34 | 92.13 |
