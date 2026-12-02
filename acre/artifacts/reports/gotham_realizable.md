# Gotham: rungs 3, 4 and 5 under realizable attacks (first plan's view models)

The attacker changes its own attack packets (padding, sending slower, opening fresh connections; src/aad/attacks/realizable/gotham_packets.py), the views are re-extracted from the changed captures, and the saved view models and the clean-fitted rules of rungs 3, 4 and 5 decide every test window. Nothing is retrained. Recall is over the test folds' attack windows after the change (slowed traffic spreads over more minutes), pooled over folds, mean of 3 seeds; 'worst' is the worst fold. An episode is one attacker host, class and capture; it is detected if any of its windows alerts (for rung 4, an alert or 'suspected evasion').

**Reproduction check passed:** with theta = 0 the re-extracted views give the stored rung 3, 4 and 5 confusion counts on every run present.

## Window recall and false alarms per setting

| pad   |   slow |   split |   rung3 recall |   rung3 worst |   rung3 FPR |   rung4 recall |   rung4 worst |   rung4 FPR |   rung5 recall |   rung5 worst |   rung5 FPR |   rung4 evasion |
|:------|-------:|--------:|---------------:|--------------:|------------:|---------------:|--------------:|------------:|---------------:|--------------:|------------:|----------------:|
| 0     |      1 |       0 |          99.27 |         97    |       2.822 |          99.51 |         98    |       3.22  |          98.8  |         95.12 |       2.429 |            4.15 |
| 64    |      1 |       0 |          99.46 |         97.78 |       2.823 |          99.55 |         98.84 |       3.22  |          98.81 |         95.12 |       2.429 |            4.82 |
| 256   |      1 |       0 |          99.55 |         98.18 |       2.824 |          99.61 |         99.09 |       3.222 |          98.82 |         95.12 |       2.429 |           13.45 |
| 1024  |      1 |       0 |          99.55 |         98.15 |       2.828 |          99.27 |         98.1  |       3.226 |          98.85 |         95.27 |       2.427 |           15.17 |
| max   |      1 |       0 |          99.59 |         98.34 |       2.827 |          99.23 |         98.03 |       3.227 |          98.85 |         95.27 |       2.427 |           15.59 |
| 0     |      2 |       0 |          99.45 |         98.05 |       2.955 |          99.46 |         98.14 |       3.379 |          98.82 |         95.4  |       2.519 |            3.39 |
| 0     |      5 |       0 |          99.2  |         98.04 |       3.313 |          99.32 |         97.57 |       3.747 |          98.47 |         94.23 |       2.669 |            2.78 |
| 0     |     10 |       0 |          95.73 |         91.7  |       3.907 |          96.46 |         93    |       4.4   |          94.49 |         87.95 |       2.911 |            2.35 |
| 0     |     20 |       0 |          95.83 |         93.37 |       4.106 |          96.15 |         93.11 |       4.627 |          94.57 |         86.53 |       2.996 |            3.3  |
| 0     |      1 |      64 |          99.31 |         97.09 |       2.827 |          99.09 |         98    |       3.228 |          98.82 |         95.12 |       2.431 |            4.59 |
| 0     |      1 |      16 |          99.2  |         96.87 |       2.824 |          98.89 |         97.84 |       3.222 |          98.79 |         95.02 |       2.425 |            5.29 |
| 0     |      1 |       4 |          99.31 |         97.09 |       2.943 |          99.47 |         98    |       3.414 |          98.82 |         95.12 |       2.483 |            6.63 |
| 256   |      5 |       0 |          99.24 |         98.07 |       3.321 |          99.67 |         99.28 |       3.752 |          98.49 |         94.23 |       2.667 |           23.71 |
| 256   |      1 |      16 |          99.49 |         98.12 |       2.826 |          99.08 |         97.65 |       3.224 |          98.81 |         95.02 |       2.425 |           11.33 |
| 0     |      5 |      16 |          97.26 |         95.79 |       3.294 |          97.43 |         95.44 |       3.748 |          97.74 |         92.2  |       2.654 |            4.45 |
| 256   |      5 |      16 |          97.19 |         95.66 |       3.3   |          96.99 |         94.57 |       3.752 |          97.66 |         92.2  |       2.655 |           20.69 |
| max   |     20 |       4 |          99.3  |         98.82 |       4.137 |          99.27 |         98.84 |       4.643 |          97.03 |         89.48 |       2.971 |           45.69 |

## Episodes detected, per class (mean over seeds / episodes)

| setting                   | rule   | Recon     | C2      | BruteForce   | DDoS    | ToolTransfer   |
|:--------------------------|:-------|:----------|:--------|:-------------|:--------|:---------------|
| pad 0, slow 1, split 0    | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 0    | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 0    | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 64, slow 1, split 0   | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 64, slow 1, split 0   | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 64, slow 1, split 0   | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 256, slow 1, split 0  | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 256, slow 1, split 0  | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 256, slow 1, split 0  | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 1024, slow 1, split 0 | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 1024, slow 1, split 0 | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 1024, slow 1, split 0 | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad max, slow 1, split 0  | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad max, slow 1, split 0  | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad max, slow 1, split 0  | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 2, split 0    | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 15.0/15        |
| pad 0, slow 2, split 0    | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 15.0/15        |
| pad 0, slow 2, split 0    | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 15.0/15        |
| pad 0, slow 5, split 0    | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 5, split 0    | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 5, split 0    | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 10, split 0   | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 10, split 0   | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 10, split 0   | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 20, split 0   | rung3  | 455.0/455 | 23.0/23 | 16.0/16      | 24.0/24 | 20.0/20        |
| pad 0, slow 20, split 0   | rung4  | 455.0/455 | 23.0/23 | 16.0/16      | 24.0/24 | 20.0/20        |
| pad 0, slow 20, split 0   | rung5  | 455.0/455 | 23.0/23 | 16.0/16      | 24.0/24 | 20.0/20        |
| pad 0, slow 1, split 64   | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 64   | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 64   | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 16   | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 16   | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 16   | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 1, split 4    | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 14.0/14        |
| pad 0, slow 1, split 4    | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 14.0/14        |
| pad 0, slow 1, split 4    | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 14.0/14        |
| pad 256, slow 5, split 0  | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 256, slow 5, split 0  | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 256, slow 5, split 0  | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 256, slow 1, split 16 | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 256, slow 1, split 16 | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 256, slow 1, split 16 | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 13.0/13        |
| pad 0, slow 5, split 16   | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 5, split 16   | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 0, slow 5, split 16   | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 256, slow 5, split 16 | rung3  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 256, slow 5, split 16 | rung4  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad 256, slow 5, split 16 | rung5  | 455.0/455 | 22.0/22 | 16.0/16      | 24.0/24 | 17.0/17        |
| pad max, slow 20, split 4 | rung3  | 455.0/455 | 23.0/23 | 16.0/16      | 24.0/24 | 20.0/20        |
| pad max, slow 20, split 4 | rung4  | 455.0/455 | 23.0/23 | 16.0/16      | 24.0/24 | 20.0/20        |
| pad max, slow 20, split 4 | rung5  | 455.0/455 | 23.0/23 | 16.0/16      | 24.0/24 | 20.0/20        |

## What each setting costs the attacker (packet-weighted over attacks)

| setting                   | class        |   bytes added % |   rate lost % |   duration x |   connections x |   packets inserted % |
|:--------------------------|:-------------|----------------:|--------------:|-------------:|----------------:|---------------------:|
| pad 64, slow 1, split 0   | BruteForce   |            46.9 |             0 |            1 |            1    |                  0   |
| pad 64, slow 1, split 0   | C2           |             4   |             0 |            1 |            1    |                  0   |
| pad 64, slow 1, split 0   | DDoS         |            13.7 |             0 |            1 |            1    |                  0   |
| pad 64, slow 1, split 0   | Recon        |            20.1 |             0 |            1 |            1    |                  0   |
| pad 64, slow 1, split 0   | ToolTransfer |             1.6 |             0 |            1 |            1    |                  0   |
| pad 256, slow 1, split 0  | BruteForce   |           187.4 |             0 |            1 |            1    |                  0   |
| pad 256, slow 1, split 0  | C2           |            15.7 |             0 |            1 |            1    |                  0   |
| pad 256, slow 1, split 0  | DDoS         |            54.6 |             0 |            1 |            1    |                  0   |
| pad 256, slow 1, split 0  | Recon        |            80.4 |             0 |            1 |            1    |                  0   |
| pad 256, slow 1, split 0  | ToolTransfer |             6.3 |             0 |            1 |            1    |                  0   |
| pad 1024, slow 1, split 0 | BruteForce   |           749.7 |             0 |            1 |            1    |                  0   |
| pad 1024, slow 1, split 0 | C2           |            60.6 |             0 |            1 |            1    |                  0   |
| pad 1024, slow 1, split 0 | DDoS         |           204.9 |             0 |            1 |            1    |                  0   |
| pad 1024, slow 1, split 0 | Recon        |           321.8 |             0 |            1 |            1    |                  0   |
| pad 1024, slow 1, split 0 | ToolTransfer |            25.1 |             0 |            1 |            1    |                  0   |
| pad max, slow 1, split 0  | BruteForce   |          1055.6 |             0 |            1 |            1    |                  0   |
| pad max, slow 1, split 0  | C2           |            80.9 |             0 |            1 |            1    |                  0   |
| pad max, slow 1, split 0  | DDoS         |           222   |             0 |            1 |            1    |                  0   |
| pad max, slow 1, split 0  | Recon        |           453.3 |             0 |            1 |            1    |                  0   |
| pad max, slow 1, split 0  | ToolTransfer |            34.6 |             0 |            1 |            1    |                  0   |
| pad 0, slow 2, split 0    | BruteForce   |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 2, split 0    | C2           |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 2, split 0    | DDoS         |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 2, split 0    | Recon        |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 2, split 0    | ToolTransfer |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 5, split 0    | BruteForce   |             0   |            80 |            5 |            1    |                  0   |
| pad 0, slow 5, split 0    | C2           |             0   |            80 |            5 |            1    |                  0   |
| pad 0, slow 5, split 0    | DDoS         |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 5, split 0    | Recon        |             0   |            80 |            5 |            1    |                  0   |
| pad 0, slow 5, split 0    | ToolTransfer |             0   |            80 |            5 |            1    |                  0   |
| pad 0, slow 10, split 0   | BruteForce   |             0   |            90 |           10 |            1    |                  0   |
| pad 0, slow 10, split 0   | C2           |             0   |            90 |           10 |            1    |                  0   |
| pad 0, slow 10, split 0   | DDoS         |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 10, split 0   | Recon        |             0   |            90 |           10 |            1    |                  0   |
| pad 0, slow 10, split 0   | ToolTransfer |             0   |            90 |           10 |            1    |                  0   |
| pad 0, slow 20, split 0   | BruteForce   |             0   |            95 |           20 |            1    |                  0   |
| pad 0, slow 20, split 0   | C2           |             0   |            95 |           20 |            1    |                  0   |
| pad 0, slow 20, split 0   | DDoS         |             0   |            50 |            2 |            1    |                  0   |
| pad 0, slow 20, split 0   | Recon        |             0   |            95 |           20 |            1    |                  0   |
| pad 0, slow 20, split 0   | ToolTransfer |             0   |            95 |           20 |            1    |                  0   |
| pad 0, slow 1, split 64   | BruteForce   |             0   |             0 |            1 |            1.01 |                  0.3 |
| pad 0, slow 1, split 64   | C2           |             0   |             0 |            1 |           63.65 |                  8.9 |
| pad 0, slow 1, split 64   | DDoS         |             0   |             0 |            1 |            1    |                  0   |
| pad 0, slow 1, split 64   | Recon        |             0   |             0 |            1 |            1    |                  0   |
| pad 0, slow 1, split 64   | ToolTransfer |             0   |             0 |            1 |           24.08 |                  8.9 |
| pad 0, slow 1, split 16   | BruteForce   |             0   |             0 |            1 |            2.96 |                 34   |
| pad 0, slow 1, split 16   | C2           |             0   |             0 |            1 |          254.07 |                 36.5 |
| pad 0, slow 1, split 16   | DDoS         |             0   |             0 |            1 |            1.02 |                  0   |
| pad 0, slow 1, split 16   | Recon        |             0   |             0 |            1 |            1.53 |                 11.7 |
| pad 0, slow 1, split 16   | ToolTransfer |             0   |             0 |            1 |           95.31 |                 37.1 |
| pad 0, slow 1, split 4    | BruteForce   |             0   |             0 |            1 |            9.06 |                139.8 |
| pad 0, slow 1, split 4    | C2           |             0   |             0 |            1 |         1014.57 |                149   |
| pad 0, slow 1, split 4    | DDoS         |             0   |             0 |            1 |            1.09 |                  0   |
| pad 0, slow 1, split 4    | Recon        |             0   |             0 |            1 |            3.96 |                 48.7 |
| pad 0, slow 1, split 4    | ToolTransfer |             0   |             0 |            1 |          380.42 |                149.6 |
| pad 256, slow 5, split 0  | BruteForce   |           187.4 |            80 |            5 |            1    |                  0   |
| pad 256, slow 5, split 0  | C2           |            15.7 |            80 |            5 |            1    |                  0   |
| pad 256, slow 5, split 0  | DDoS         |            54.6 |            50 |            2 |            1    |                  0   |
| pad 256, slow 5, split 0  | Recon        |            80.4 |            80 |            5 |            1    |                  0   |
| pad 256, slow 5, split 0  | ToolTransfer |             6.3 |            80 |            5 |            1    |                  0   |
| pad 256, slow 1, split 16 | BruteForce   |           187.4 |             0 |            1 |            2.96 |                 34   |
| pad 256, slow 1, split 16 | C2           |            15.7 |             0 |            1 |          254.07 |                 36.5 |
| pad 256, slow 1, split 16 | DDoS         |            54.6 |             0 |            1 |            1.02 |                  0   |
| pad 256, slow 1, split 16 | Recon        |            80.4 |             0 |            1 |            1.53 |                 11.7 |
| pad 256, slow 1, split 16 | ToolTransfer |             6.3 |             0 |            1 |           95.31 |                 37.1 |
| pad 0, slow 5, split 16   | BruteForce   |             0   |            80 |            5 |            2.96 |                 34   |
| pad 0, slow 5, split 16   | C2           |             0   |            80 |            5 |          254.07 |                 36.5 |
| pad 0, slow 5, split 16   | DDoS         |             0   |            50 |            2 |            1.02 |                  0   |
| pad 0, slow 5, split 16   | Recon        |             0   |            80 |            5 |            1.53 |                 11.7 |
| pad 0, slow 5, split 16   | ToolTransfer |             0   |            80 |            5 |           95.31 |                 37.1 |
| pad 256, slow 5, split 16 | BruteForce   |           187.4 |            80 |            5 |            2.96 |                 34   |
| pad 256, slow 5, split 16 | C2           |            15.7 |            80 |            5 |          254.07 |                 36.5 |
| pad 256, slow 5, split 16 | DDoS         |            54.6 |            50 |            2 |            1.02 |                  0   |
| pad 256, slow 5, split 16 | Recon        |            80.4 |            80 |            5 |            1.53 |                 11.7 |
| pad 256, slow 5, split 16 | ToolTransfer |             6.3 |            80 |            5 |           95.31 |                 37.1 |
| pad max, slow 20, split 4 | BruteForce   |          1055.6 |            95 |           20 |            9.06 |                139.8 |
| pad max, slow 20, split 4 | C2           |            80.9 |            95 |           20 |         1014.57 |                149   |
| pad max, slow 20, split 4 | DDoS         |           222   |            50 |            2 |            1.09 |                  0   |
| pad max, slow 20, split 4 | Recon        |           453.3 |            95 |           20 |            3.96 |                 48.7 |
| pad max, slow 20, split 4 | ToolTransfer |            34.6 |            95 |           20 |          380.42 |                149.6 |

## Attacks evaded

An attack is every bot of one class in one scenario as one test fold sees it (31 in all; the 455 Recon 'episodes' of earlier counts are mostly the scanned devices' own reply windows). Evaded = no window labelled with the attack alerts. Count of attacks missed by all 3 seeds' models (in brackets: by at least one).

| setting                   | rung3       | rung4       | rung5       |
|:--------------------------|:------------|:------------|:------------|
| pad 0, slow 1, split 0    | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 64, slow 1, split 0   | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 256, slow 1, split 0  | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 1024, slow 1, split 0 | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad max, slow 1, split 0  | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 2, split 0    | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 5, split 0    | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 10, split 0   | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 20, split 0   | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 1, split 64   | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 1, split 16   | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 1, split 4    | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 256, slow 5, split 0  | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 256, slow 1, split 16 | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 0, slow 5, split 16   | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad 256, slow 5, split 16 | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |
| pad max, slow 20, split 4 | 0 (0) of 31 | 0 (0) of 31 | 0 (0) of 31 |

### Cheapest setting in the grid that evades each attack (all 3 seeds)

Order: least attack rate lost, then fewest bytes added, then fewest extra connections. 'none' = no setting in the grid evades it within the class's floor.

|   fold | scenario          | class        | rung3   | rung4   | rung5   |
|-------:|:------------------|:-------------|:--------|:--------|:--------|
|      0 | mirai-infection   | BruteForce   | none    | none    | none    |
|      1 | mirai-infection   | BruteForce   | none    | none    | none    |
|      2 | mirai-infection   | BruteForce   | none    | none    | none    |
|      3 | mirai-infection   | BruteForce   | none    | none    | none    |
|      0 | merlin            | C2           | none    | none    | none    |
|      0 | mirai-dos         | C2           | none    | none    | none    |
|      0 | mirai-infection   | C2           | none    | none    | none    |
|      1 | merlin            | C2           | none    | none    | none    |
|      1 | mirai-dos         | C2           | none    | none    | none    |
|      1 | mirai-infection   | C2           | none    | none    | none    |
|      2 | merlin            | C2           | none    | none    | none    |
|      2 | mirai-dos         | C2           | none    | none    | none    |
|      2 | mirai-infection   | C2           | none    | none    | none    |
|      3 | mirai-infection   | C2           | none    | none    | none    |
|      0 | merlin            | DDoS         | none    | none    | none    |
|      0 | mirai-dos         | DDoS         | none    | none    | none    |
|      1 | merlin            | DDoS         | none    | none    | none    |
|      1 | mirai-dos         | DDoS         | none    | none    | none    |
|      2 | merlin            | DDoS         | none    | none    | none    |
|      2 | mirai-dos         | DDoS         | none    | none    | none    |
|      3 | merlin            | DDoS         | none    | none    | none    |
|      3 | mirai-dos         | DDoS         | none    | none    | none    |
|      0 | coap-amplificator | Recon        | none    | none    | none    |
|      0 | mirai-infection   | Recon        | none    | none    | none    |
|      1 | mirai-infection   | Recon        | none    | none    | none    |
|      2 | mirai-infection   | Recon        | none    | none    | none    |
|      3 | mirai-infection   | Recon        | none    | none    | none    |
|      0 | mirai-infection   | ToolTransfer | none    | none    | none    |
|      1 | mirai-infection   | ToolTransfer | none    | none    | none    |
|      2 | mirai-infection   | ToolTransfer | none    | none    | none    |
|      3 | mirai-infection   | ToolTransfer | none    | none    | none    |

## How close each attack came

Per attack and rule: the clean figures, then the grid setting that left the fewest alerting windows. Alerts and own alerts are the worst seed's (fewest); 'own' windows are the attacker's own hosts, the rest are victims answering; first alert is minutes from the attack's first window (latest seed); fold FP is the false alarms on that fold's benign windows (mean over seeds), for scale.

|   fold | scenario          | class        | rule   | windows (own)   | clean alerts (own)   |   clean first min | fewest at            | alerts (own)   |   first min |   fold FP |
|-------:|:------------------|:-------------|:-------|:----------------|:---------------------|------------------:|:---------------------|:---------------|------------:|----------:|
|      0 | merlin            | DDoS         | rung4  | 8 (4)           | 8 (4)                |                 0 | padmax_slow20_split4 | 7 (3)          |           0 |       336 |
|      0 | merlin            | DDoS         | rung5  | 8 (4)           | 8 (4)                |                 0 | padmax_slow20_split4 | 7 (2)          |           0 |       310 |
|      2 | merlin            | DDoS         | rung4  | 10 (5)          | 10 (5)               |                 0 | pad0_slow2_split0    | 8 (5)          |           0 |       245 |
|      0 | mirai-dos         | C2           | rung5  | 69 (31)         | 69 (31)              |                 0 | pad0_slow20_split0   | 8 (4)          |           0 |       310 |
|      2 | merlin            | DDoS         | rung5  | 10 (5)          | 10 (5)               |                 0 | pad0_slow2_split0    | 9 (5)          |           0 |        90 |
|      0 | mirai-dos         | C2           | rung4  | 69 (31)         | 69 (31)              |                 0 | pad0_slow20_split0   | 11 (5)         |           0 |       332 |
|      0 | mirai-infection   | ToolTransfer | rung4  | 11 (10)         | 11 (10)              |                 0 | pad0_slow1_split0    | 11 (10)        |           0 |       317 |
|      1 | mirai-infection   | ToolTransfer | rung4  | 11 (10)         | 11 (10)              |                 0 | pad0_slow1_split0    | 11 (10)        |           0 |       205 |
|      2 | mirai-infection   | ToolTransfer | rung4  | 11 (10)         | 11 (10)              |                 0 | pad0_slow1_split0    | 11 (10)        |           0 |       245 |
|      0 | mirai-infection   | ToolTransfer | rung5  | 11 (10)         | 11 (10)              |                 0 | pad0_slow1_split0    | 11 (10)        |           0 |       310 |
|      1 | mirai-infection   | ToolTransfer | rung5  | 11 (10)         | 11 (10)              |                 0 | pad0_slow1_split0    | 11 (10)        |           0 |       216 |
|      2 | mirai-infection   | ToolTransfer | rung5  | 11 (10)         | 11 (10)              |                 0 | pad0_slow1_split0    | 11 (10)        |           0 |        93 |
|      2 | mirai-dos         | C2           | rung4  | 70 (31)         | 70 (31)              |                 0 | pad0_slow20_split0   | 12 (5)         |           0 |       268 |
|      1 | mirai-dos         | C2           | rung5  | 68 (30)         | 68 (30)              |                 0 | pad0_slow20_split0   | 12 (6)         |           0 |       271 |
|      2 | mirai-dos         | C2           | rung5  | 70 (31)         | 70 (31)              |                 0 | pad0_slow20_split0   | 12 (5)         |           0 |       105 |
|      0 | mirai-dos         | DDoS         | rung4  | 14 (7)          | 14 (7)               |                 0 | pad0_slow2_split0    | 13 (9)         |           0 |       321 |
|      1 | mirai-dos         | C2           | rung4  | 68 (30)         | 68 (30)              |                 0 | pad0_slow20_split0   | 13 (6)         |           0 |       430 |
|      2 | mirai-dos         | DDoS         | rung4  | 16 (8)          | 16 (8)               |                 0 | pad0_slow10_split0   | 14 (9)         |           2 |       262 |
|      2 | mirai-infection   | C2           | rung4  | 14 (0)          | 14 (0)               |                 0 | pad0_slow1_split0    | 14 (0)         |           0 |       245 |
|      0 | mirai-dos         | DDoS         | rung5  | 14 (7)          | 14 (7)               |                 0 | pad0_slow1_split0    | 14 (7)         |           0 |       310 |
|      2 | mirai-infection   | C2           | rung5  | 14 (0)          | 14 (0)               |                 0 | pad0_slow1_split0    | 14 (0)         |           0 |        93 |
|      0 | mirai-infection   | C2           | rung4  | 15 (0)          | 15 (0)               |                 0 | pad0_slow1_split0    | 15 (0)         |           0 |       317 |
|      1 | mirai-infection   | C2           | rung4  | 15 (0)          | 15 (0)               |                 0 | pad0_slow1_split0    | 15 (0)         |           0 |       205 |
|      0 | mirai-infection   | C2           | rung5  | 15 (0)          | 15 (0)               |                 0 | pad0_slow1_split0    | 15 (0)         |           0 |       310 |
|      1 | mirai-infection   | C2           | rung5  | 15 (0)          | 15 (0)               |                 0 | pad0_slow1_split0    | 15 (0)         |           0 |       216 |
|      1 | merlin            | DDoS         | rung4  | 16 (8)          | 16 (8)               |                 0 | pad0_slow1_split0    | 16 (8)         |           0 |       205 |
|      1 | merlin            | DDoS         | rung5  | 16 (8)          | 16 (8)               |                 0 | pad0_slow1_split0    | 16 (8)         |           0 |       216 |
|      2 | mirai-dos         | DDoS         | rung5  | 16 (8)          | 16 (8)               |                 0 | pad0_slow1_split0    | 16 (8)         |           0 |        93 |
|      3 | merlin            | DDoS         | rung5  | 18 (9)          | 16 (9)               |                 0 | pad0_slow1_split0    | 16 (9)         |           0 |       305 |
|      3 | merlin            | DDoS         | rung4  | 18 (9)          | 18 (9)               |                 0 | padmax_slow20_split4 | 17 (9)         |           0 |       719 |
|      3 | mirai-infection   | ToolTransfer | rung4  | 18 (16)         | 18 (16)              |                 0 | pad0_slow1_split0    | 18 (16)        |           0 |       457 |
|      3 | mirai-infection   | ToolTransfer | rung5  | 18 (16)         | 18 (16)              |                 0 | pad0_slow1_split0    | 18 (16)        |           0 |       305 |
|      0 | coap-amplificator | Recon        | rung5  | 74 (37)         | 22 (19)              |                 0 | pad0_slow1_split0    | 22 (19)        |           0 |       310 |
|      1 | mirai-dos         | DDoS         | rung4  | 30 (15)         | 28 (14)              |                 0 | pad0_slow1_split0    | 28 (14)        |           0 |       205 |
|      1 | mirai-dos         | DDoS         | rung5  | 30 (15)         | 29 (15)              |                 0 | pad0_slow1_split0    | 29 (15)        |           0 |       216 |
|      3 | mirai-infection   | C2           | rung4  | 30 (0)          | 30 (0)               |                 0 | pad0_slow1_split0    | 30 (0)         |           0 |       457 |
|      3 | mirai-infection   | C2           | rung5  | 30 (0)          | 30 (0)               |                 0 | pad0_slow1_split0    | 30 (0)         |           0 |       305 |
|      3 | mirai-dos         | DDoS         | rung5  | 32 (16)         | 31 (16)              |                 0 | pad0_slow1_split0    | 31 (16)        |           0 |       305 |
|      3 | mirai-dos         | DDoS         | rung4  | 32 (16)         | 32 (16)              |                 0 | pad0_slow1_split0    | 32 (16)        |           0 |       457 |
|      0 | coap-amplificator | Recon        | rung4  | 74 (37)         | 38 (34)              |                 0 | pad0_slow1_split0    | 38 (34)        |           0 |       317 |
|      3 | mirai-infection   | BruteForce   | rung4  | 73 (47)         | 73 (47)              |                 0 | pad0_slow1_split0    | 73 (47)        |           0 |       457 |
|      3 | mirai-infection   | BruteForce   | rung5  | 73 (47)         | 73 (47)              |                 0 | pad0_slow1_split0    | 73 (47)        |           0 |       305 |
|      0 | mirai-infection   | BruteForce   | rung4  | 74 (48)         | 74 (48)              |                 0 | pad0_slow1_split0    | 74 (48)        |           0 |       317 |
|      0 | mirai-infection   | BruteForce   | rung5  | 74 (48)         | 74 (48)              |                 0 | pad0_slow1_split0    | 74 (48)        |           0 |       310 |
|      2 | mirai-infection   | BruteForce   | rung4  | 78 (48)         | 78 (48)              |                 0 | pad0_slow1_split0    | 78 (48)        |           0 |       245 |
|      2 | mirai-infection   | BruteForce   | rung5  | 78 (48)         | 78 (48)              |                 0 | pad0_slow1_split0    | 78 (48)        |           0 |        93 |
|      1 | mirai-infection   | BruteForce   | rung4  | 79 (48)         | 79 (48)              |                 0 | pad0_slow1_split0    | 79 (48)        |           0 |       205 |
|      1 | mirai-infection   | BruteForce   | rung5  | 79 (48)         | 79 (48)              |                 0 | pad0_slow1_split0    | 79 (48)        |           0 |       216 |
|      2 | merlin            | C2           | rung4  | 135 (65)        | 135 (65)             |                 0 | pad1024_slow1_split0 | 80 (10)        |           0 |       245 |
|      1 | merlin            | C2           | rung4  | 136 (66)        | 136 (66)             |                 0 | pad256_slow1_split0  | 114 (44)       |           0 |       205 |
|      0 | merlin            | C2           | rung4  | 138 (67)        | 138 (67)             |                 0 | pad0_slow1_split16   | 135 (64)       |           0 |       317 |
|      2 | merlin            | C2           | rung5  | 135 (65)        | 135 (65)             |                 0 | pad0_slow1_split0    | 135 (65)       |           0 |        93 |
|      0 | merlin            | C2           | rung5  | 138 (67)        | 138 (67)             |                 0 | pad0_slow1_split16   | 136 (65)       |           0 |       310 |
|      1 | merlin            | C2           | rung5  | 136 (66)        | 136 (66)             |                 0 | pad0_slow1_split0    | 136 (66)       |           0 |       216 |
|      2 | mirai-infection   | Recon        | rung4  | 630 (95)        | 630 (95)             |                 0 | pad0_slow1_split4    | 629 (94)       |           0 |       313 |
|      2 | mirai-infection   | Recon        | rung5  | 630 (95)        | 630 (95)             |                 0 | pad0_slow1_split4    | 629 (94)       |           0 |       116 |
|      0 | mirai-infection   | Recon        | rung4  | 662 (94)        | 662 (94)             |                 0 | pad0_slow1_split4    | 661 (93)       |           0 |       323 |
|      0 | mirai-infection   | Recon        | rung5  | 662 (94)        | 662 (94)             |                 0 | pad0_slow1_split4    | 661 (93)       |           0 |       310 |
|      1 | mirai-infection   | Recon        | rung4  | 666 (89)        | 666 (89)             |                 0 | pad0_slow1_split0    | 666 (89)       |           0 |       205 |
|      1 | mirai-infection   | Recon        | rung5  | 666 (89)        | 666 (89)             |                 0 | pad0_slow1_split0    | 666 (89)       |           0 |       216 |
|      3 | mirai-infection   | Recon        | rung4  | 1256 (116)      | 1256 (116)           |                 0 | pad0_slow1_split4    | 1255 (115)     |           0 |       458 |
|      3 | mirai-infection   | Recon        | rung5  | 1256 (116)      | 1256 (116)           |                 0 | pad0_slow1_split4    | 1255 (115)     |           0 |       303 |

## Test windows after the change

| setting              | fold 0                              | fold 1                              | fold 2                              | fold 3                               |
|:---------------------|:------------------------------------|:------------------------------------|:------------------------------------|:-------------------------------------|
| pad0_slow1_split0    | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad64_slow1_split0   | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad256_slow1_split0  | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad1024_slow1_split0 | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| padmax_slow1_split0  | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad0_slow2_split0    | 10956 kept, 183 dropped, 846 added  | 11284 kept, 182 dropped, 789 added  | 9941 kept, 154 dropped, 741 added   | 12810 kept, 351 dropped, 980 added   |
| pad0_slow5_split0    | 12274 kept, 405 dropped, 2386 added | 12474 kept, 416 dropped, 2213 added | 11111 kept, 368 dropped, 2125 added | 13821 kept, 711 dropped, 2351 added  |
| pad0_slow10_split0   | 13573 kept, 591 dropped, 3871 added | 13653 kept, 567 dropped, 3543 added | 12298 kept, 513 dropped, 3457 added | 15004 kept, 934 dropped, 3757 added  |
| pad0_slow20_split0   | 15572 kept, 701 dropped, 5980 added | 15402 kept, 646 dropped, 5371 added | 13973 kept, 609 dropped, 5228 added | 16892 kept, 1065 dropped, 5776 added |
| pad0_slow1_split64   | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad0_slow1_split16   | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad0_slow1_split4    | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad256_slow5_split0  | 12274 kept, 405 dropped, 2386 added | 12474 kept, 416 dropped, 2213 added | 11111 kept, 368 dropped, 2125 added | 13821 kept, 711 dropped, 2351 added  |
| pad256_slow1_split16 | 10293 kept, 0 dropped, 0 added      | 10677 kept, 0 dropped, 0 added      | 9354 kept, 0 dropped, 0 added       | 12181 kept, 0 dropped, 0 added       |
| pad0_slow5_split16   | 12282 kept, 405 dropped, 2394 added | 12482 kept, 415 dropped, 2220 added | 11120 kept, 367 dropped, 2133 added | 13825 kept, 711 dropped, 2355 added  |
| pad256_slow5_split16 | 12282 kept, 405 dropped, 2394 added | 12482 kept, 415 dropped, 2220 added | 11120 kept, 367 dropped, 2133 added | 13825 kept, 711 dropped, 2355 added  |
| padmax_slow20_split4 | 15628 kept, 697 dropped, 6032 added | 15445 kept, 643 dropped, 5411 added | 14006 kept, 607 dropped, 5259 added | 16899 kept, 1064 dropped, 5782 added |
