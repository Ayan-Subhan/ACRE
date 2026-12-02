# Gotham, ladder rung 3, per-flow form, causal

Views A and B read each flow as it stood at the end of each window it was active in, and each window is credited only with the flows its host sent packets in. View C is unchanged. Compared with the non-causal per-flow form of scripts/25 on the same windows, folds, seeds and 1% budget. Percentages on held-out devices.

## Family 'plan': boosted trees on views A and C, 1D-CNN on view B

Pooled over the four folds, mean over seeds:

| model           |   causal |   non-causal |   change |   causal worst fold |   causal FPR |
|:----------------|---------:|-------------:|---------:|--------------------:|-------------:|
| rung 3 per-flow |    99.65 |        99.47 |     0.19 |               99.23 |         0.49 |
| view A alone    |    98.73 |        98.66 |     0.07 |               97.67 |         0.74 |
| view B alone    |    98.87 |        98.77 |     0.1  |               97.65 |         1.05 |
| view C alone    |    98.78 |        98.78 |     0    |               96.65 |         0.4  |

Recall per attack class, rung 3, causal against non-causal (mean of folds and seeds):

| class        |   causal mean |   causal worst fold |   non-causal mean |   non-causal worst fold |
|:-------------|--------------:|--------------------:|------------------:|------------------------:|
| Recon        |         99.74 |               98.96 |             99.45 |                   97.78 |
| C2           |        100    |              100    |            100    |                  100    |
| BruteForce   |        100    |              100    |            100    |                  100    |
| DDoS         |         99.17 |               96.67 |            100    |                  100    |
| ToolTransfer |        100    |              100    |            100    |                  100    |

Probe, recall on attack windows after one view's verdict is replaced with a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| view replaced   |   causal |   non-causal |   causal C2 |   non-causal C2 |
|:----------------|---------:|-------------:|------------:|----------------:|
| none            |    99.79 |        99.62 |      100    |          100    |
| A               |    99.69 |        95.71 |       99.89 |           87.62 |
| B               |    95.88 |        98.83 |       88.48 |           97.56 |
| AB              |    94.01 |        85.89 |       76.97 |           65.25 |
| C               |    98.15 |        98.22 |       99.96 |           98.64 |

## Family 'network': AAD's MLP on views A and C, 1D-CNN on view B

Pooled over the four folds, mean over seeds:

| model           |   causal |   non-causal |   change |   causal worst fold |   causal FPR |
|:----------------|---------:|-------------:|---------:|--------------------:|-------------:|
| rung 3 per-flow |    99.24 |        98.93 |     0.31 |               97.91 |         0.75 |
| view A alone    |    98.66 |        95.89 |     2.77 |               97.16 |         0.93 |
| view B alone    |    98.87 |        98.77 |     0.1  |               97.65 |         1.05 |
| view C alone    |    97.86 |        97.86 |     0    |               95.46 |         0.69 |

Recall per attack class, rung 3, causal against non-causal (mean of folds and seeds):

| class        |   causal mean |   causal worst fold |   non-causal mean |   non-causal worst fold |
|:-------------|--------------:|--------------------:|------------------:|------------------------:|
| Recon        |         98.94 |               95.74 |             98.11 |                   92.44 |
| C2           |        100    |              100    |             99.89 |                   99.7  |
| BruteForce   |        100    |              100    |            100    |                  100    |
| DDoS         |         98.18 |               94    |             98.37 |                   96.15 |
| ToolTransfer |        100    |              100    |            100    |                  100    |

Probe, recall on attack windows after one view's verdict is replaced with a benign window's (an upper bound on a view-limited attacker, not a realizable attack):

| view replaced   |   causal |   non-causal |   causal C2 |   non-causal C2 |
|:----------------|---------:|-------------:|------------:|----------------:|
| none            |    99.2  |        98.62 |      100    |           99.89 |
| A               |    98.89 |        98.35 |       99.85 |           98.6  |
| B               |    96.67 |        92.22 |       91.52 |           88.6  |
| AB              |    93.61 |        85.86 |       79.75 |           66.85 |
| C               |    98.6  |        91.4  |      100    |           77.87 |
