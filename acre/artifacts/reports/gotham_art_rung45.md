# Gotham: rungs 4 and 5 under ART attacks (first plan's view models)

Feature-space adversarial examples from ART (FGSM, BIM, PGD, DeepFool; settings of config/attacks_gotham.yaml) against the saved view models of scripts/29, scored by the unchanged fusion rules of rungs 3, 4 and 5. Recall is on the held-out fold's attack windows, pooled over 4 folds, mean of 3 seeds; 'worst' is the worst fold.

**What these are.** Untargeted L-inf attacks on each view model's own input, not adaptive to the fusion rule. View A is a transfer attack (crafted on an MLP surrogate distilled from the LightGBM, replayed on the LightGBM); views B and C are white-box. Nothing checks that a real flow could produce the edited features: these bound a feature-space attacker and are not realizable attacks. View B's 'projected' reading rounds to valid packet tokens, which makes each token valid, not the flow.

**Reproduction check passed:** with no attack, every run's rung 3, 4 and 5 confusion counts equal the stored gotham_rung3_firstplan.json, gotham_rung4.json and gotham_rung5.json.

## Each view model on its own

Share of the attacker's flows (A, B; weighted by how many flow rows share an input) or attack windows (C) the view model still calls attack at 0.5, before and after the attack, mean over folds and seeds. For A, 'surrogate_adv' is the surrogate the examples were crafted on and 'adv' the LightGBM they transfer to. For C, 'benign_flag_change' is the change in benign test windows flagged, a side effect of the graph passing messages:

|                        |   clean |   adv |   surrogate_adv |   projected_adv |   benign_flag_change |
|:-----------------------|--------:|------:|----------------:|----------------:|---------------------:|
| ('A', 'bim', 0.1)      |   99.98 | 56.44 |           90.24 |          nan    |               nan    |
| ('A', 'deepfool', nan) |   99.98 | 18.4  |           90.12 |          nan    |               nan    |
| ('A', 'fgsm', 0.1)     |   99.98 | 59.2  |           90.91 |          nan    |               nan    |
| ('A', 'pgd', 0.1)      |   99.98 | 56.48 |           87.69 |          nan    |               nan    |
| ('B', 'bim', 0.1)      |   99.88 | 93.05 |          nan    |           95.76 |               nan    |
| ('B', 'bim', 0.3)      |   99.88 | 63.15 |          nan    |           81.87 |               nan    |
| ('B', 'bim', 0.5)      |   99.88 | 47.28 |          nan    |           30.83 |               nan    |
| ('B', 'bim', 1.0)      |   99.88 | 23.69 |          nan    |           21.34 |               nan    |
| ('B', 'deepfool', nan) |   99.88 | 17.99 |          nan    |           34.15 |               nan    |
| ('B', 'fgsm', 0.1)     |   99.88 | 93.98 |          nan    |           94.01 |               nan    |
| ('B', 'fgsm', 0.3)     |   99.88 | 73.43 |          nan    |           82.44 |               nan    |
| ('B', 'fgsm', 0.5)     |   99.88 | 52.66 |          nan    |           25.13 |               nan    |
| ('B', 'fgsm', 1.0)     |   99.88 | 37.86 |          nan    |           37.86 |               nan    |
| ('B', 'pgd', 0.1)      |   99.88 | 92.53 |          nan    |           93.83 |               nan    |
| ('B', 'pgd', 0.3)      |   99.88 | 43.03 |          nan    |           82.5  |               nan    |
| ('B', 'pgd', 0.5)      |   99.88 | 25.42 |          nan    |           23.02 |               nan    |
| ('B', 'pgd', 1.0)      |   99.88 | 16.24 |          nan    |           20.41 |               nan    |
| ('C', 'bim', 0.1)      |   86.54 | 61.34 |          nan    |          nan    |                -0.09 |
| ('C', 'fgsm', 0.1)     |   86.54 | 67.93 |          nan    |          nan    |                -0.08 |
| ('C', 'pgd', 0.1)      |   86.54 | 56.16 |          nan    |          nan    |                -0.09 |

## Rungs under attack, eps 0.1 on every view (view B feature-space)

| attack   | views attacked   | rung 5 saw it   |   rung3 |   rung4 |   rung4 worst |   rung5 |   rung5 worst |   rung4 'suspected evasion' |   probe rung4 |   probe rung5 |
|:---------|:-----------------|:----------------|--------:|--------:|--------------:|--------:|--------------:|----------------------------:|--------------:|--------------:|
| fgsm     | A                | trained         |   99.23 |   99.49 |         97.93 |   98.81 |         95.12 |                       37.41 |         99.48 |         98.3  |
| fgsm     | C                | trained         |   98.91 |   98.65 |         95.62 |   98.7  |         95.12 |                        1.47 |         98.06 |         98.06 |
| fgsm     | B                | held out        |   97.81 |   98.25 |         96.09 |   97.65 |         90.45 |                        4.15 |         96.5  |         77.81 |
| fgsm     | AB               | held out        |   97.1  |   96.59 |         89.95 |   97.68 |         90.45 |                       37.41 |         90.16 |         32.72 |
| fgsm     | AC               | held out        |   98.79 |   98.5  |         95.09 |   98.67 |         95.12 |                       30.01 |         97.66 |         63.86 |
| fgsm     | BC               | held out        |   94.25 |   96.45 |         94.43 |   97.13 |         90.39 |                        1.47 |         92.35 |         43.09 |
| fgsm     | ABC              | held out        |   93.39 |   93.96 |         86.51 |   97.12 |         90.39 |                       30.01 |        nan    |        nan    |
| bim      | A                | trained         |   99.23 |   99.49 |         97.93 |   98.81 |         95.12 |                       39.45 |         99.48 |         98.3  |
| bim      | C                | trained         |   98.88 |   98.62 |         95.56 |   98.66 |         95.12 |                        1.36 |         98.06 |         98.06 |
| bim      | B                | held out        |   97.17 |   98.11 |         96.06 |   97.63 |         90.45 |                        4.15 |         96.5  |         77.81 |
| bim      | AB               | held out        |   96.84 |   96.12 |         89.48 |   97.65 |         90.45 |                       39.45 |         90.16 |         32.72 |
| bim      | AC               | held out        |   98.19 |   98.45 |         95.02 |   98.38 |         95.12 |                       29.62 |         97.66 |         63.86 |
| bim      | BC               | held out        |   93.6  |   95.85 |         92.88 |   96.53 |         90.39 |                        1.36 |         92.35 |         43.09 |
| bim      | ABC              | held out        |   91.59 |   91.83 |         84.57 |   95.79 |         90.39 |                       29.62 |        nan    |        nan    |
| pgd      | A                | trained         |   99.23 |   99.49 |         97.93 |   98.7  |         95.12 |                       43.53 |         99.48 |         98.3  |
| pgd      | C                | trained         |   98.88 |   98.59 |         95.49 |   98.66 |         95.12 |                        1.28 |         98.06 |         98.06 |
| pgd      | B                | held out        |   96.76 |   98.1  |         96.06 |   97.51 |         89.92 |                        4.15 |         96.5  |         77.81 |
| pgd      | AB               | held out        |   96.3  |   96.23 |         90.05 |   97.39 |         89.86 |                       43.53 |         90.16 |         32.72 |
| pgd      | AC               | held out        |   98.22 |   98.41 |         94.96 |   98.09 |         95.12 |                       30.16 |         97.66 |         63.86 |
| pgd      | BC               | held out        |   93.12 |   95.81 |         92.82 |   95.96 |         89.86 |                        1.28 |         92.35 |         43.09 |
| pgd      | ABC              | held out        |   91.3  |   91.8  |         85.01 |   94.45 |         89.78 |                       30.16 |        nan    |        nan    |

## The same, view B projected to valid tokens

| attack            | views attacked   | rung 5 saw it   |   rung3 |   rung4 |   rung4 worst |   rung5 |   rung5 worst |   rung4 'suspected evasion' |   probe rung4 |   probe rung5 |
|:------------------|:-----------------|:----------------|--------:|--------:|--------------:|--------:|--------------:|----------------------------:|--------------:|--------------:|
| fgsm, B projected | A                | trained         |   99.23 |   99.49 |         97.93 |   98.81 |         95.12 |                       37.41 |         99.48 |         98.3  |
| fgsm, B projected | C                | trained         |   98.91 |   98.65 |         95.62 |   98.7  |         95.12 |                        1.47 |         98.06 |         98.06 |
| fgsm, B projected | B                | held out        |   98.38 |   98.45 |         96.16 |   97.69 |         90.67 |                        4.15 |         96.5  |         77.81 |
| fgsm, B projected | AB               | held out        |   98.38 |   97.6  |         94.08 |   97.71 |         90.67 |                       37.41 |         90.16 |         32.72 |
| fgsm, B projected | AC               | held out        |   98.79 |   98.5  |         95.09 |   98.67 |         95.12 |                       30.01 |         97.66 |         63.86 |
| fgsm, B projected | BC               | held out        |   96.78 |   96.67 |         95.2  |   97.55 |         90.67 |                        1.47 |         92.35 |         43.09 |
| fgsm, B projected | ABC              | held out        |   96.32 |   95.05 |         90.83 |   97.53 |         90.67 |                       30.01 |        nan    |        nan    |
| bim, B projected  | A                | trained         |   99.23 |   99.49 |         97.93 |   98.81 |         95.12 |                       39.45 |         99.48 |         98.3  |
| bim, B projected  | C                | trained         |   98.88 |   98.62 |         95.56 |   98.66 |         95.12 |                        1.36 |         98.06 |         98.06 |
| bim, B projected  | B                | held out        |   98.44 |   98.94 |         97.97 |   98.7  |         94.74 |                        4.15 |         96.5  |         77.81 |
| bim, B projected  | AB               | held out        |   98.42 |   98.6  |         97.46 |   98.71 |         94.74 |                       39.45 |         90.16 |         32.72 |
| bim, B projected  | AC               | held out        |   98.19 |   98.45 |         95.02 |   98.38 |         95.12 |                       29.62 |         97.66 |         63.86 |
| bim, B projected  | BC               | held out        |   97.14 |   97.14 |         95.07 |   98.54 |         94.74 |                        1.36 |         92.35 |         43.09 |
| bim, B projected  | ABC              | held out        |   96.42 |   95.82 |         90.79 |   98.24 |         94.74 |                       29.62 |        nan    |        nan    |
| pgd, B projected  | A                | trained         |   99.23 |   99.49 |         97.93 |   98.7  |         95.12 |                       43.53 |         99.48 |         98.3  |
| pgd, B projected  | C                | trained         |   98.88 |   98.59 |         95.49 |   98.66 |         95.12 |                        1.28 |         98.06 |         98.06 |
| pgd, B projected  | B                | held out        |   98.43 |   98.52 |         96.16 |   98.58 |         94.55 |                        4.15 |         96.5  |         77.81 |
| pgd, B projected  | AB               | held out        |   98.41 |   98.18 |         96.16 |   98.47 |         94.55 |                       43.53 |         90.16 |         32.72 |
| pgd, B projected  | AC               | held out        |   98.22 |   98.41 |         94.96 |   98.09 |         95.12 |                       30.16 |         97.66 |         63.86 |
| pgd, B projected  | BC               | held out        |   96.8  |   96.64 |         95.04 |   98.43 |         94.55 |                        1.28 |         92.35 |         43.09 |
| pgd, B projected  | ABC              | held out        |   94.68 |   95.29 |         90.76 |   97.86 |         94.55 |                       30.16 |        nan    |        nan    |

## DeepFool (minimal perturbation, no budget; views A and B only)

| attack                | views attacked   | rung 5 saw it   |   rung3 |   rung4 |   rung4 worst |   rung5 |   rung5 worst |   rung4 'suspected evasion' |   probe rung4 |   probe rung5 |
|:----------------------|:-----------------|:----------------|--------:|--------:|--------------:|--------:|--------------:|----------------------------:|--------------:|--------------:|
| deepfool              | A                | trained         |   99.46 |   99.66 |         98.65 |   98.59 |         95.12 |                       72.65 |         99.48 |         98.3  |
| deepfool              | B                | held out        |   97.1  |   98.55 |         96.49 |   97.32 |         88.73 |                        4.15 |         96.5  |         77.81 |
| deepfool              | AB               | held out        |   96.88 |   97.16 |         93.57 |   93.79 |         87.92 |                       72.65 |         90.16 |         32.72 |
| deepfool, B projected | A                | trained         |   99.46 |   99.66 |         98.65 |   98.59 |         95.12 |                       72.65 |         99.48 |         98.3  |
| deepfool, B projected | B                | held out        |   97.21 |   98.91 |         97.06 |   96.94 |         87.23 |                        4.15 |         96.5  |         77.81 |
| deepfool, B projected | AB               | held out        |   97.2  |   98.62 |         96.03 |   93.49 |         87.04 |                       72.65 |         90.16 |         32.72 |

Clean recall for comparison: rung3 99.27% (worst 97.00%), rung4 99.51% (worst 98.00%), rung5 98.80% (worst 95.12%). 'probe' columns are the substitution probe of scripts/28 on the same windows.

## View B's budget

Rounding to valid tokens undoes any change below 0.5 to a 0/1 channel (direction, flag bits), so the projected reading only moves the size bin until eps reaches 0.5. In 'ABC', A and C stay at eps 0.1:

| attack   |   B eps | B reading   | views attacked   |   rung4 |   rung5 |
|:---------|--------:|:------------|:-----------------|--------:|--------:|
| fgsm     |     0.1 | feature     | B                |   98.25 |   97.65 |
| fgsm     |     0.1 | feature     | ABC              |   93.96 |   97.12 |
| fgsm     |     0.1 | projected   | B                |   98.45 |   97.69 |
| fgsm     |     0.1 | projected   | ABC              |   95.05 |   97.53 |
| fgsm     |     0.3 | feature     | B                |   97.39 |   95.62 |
| fgsm     |     0.3 | feature     | ABC              |   90.39 |   94.9  |
| fgsm     |     0.3 | projected   | B                |   98.21 |   97.59 |
| fgsm     |     0.3 | projected   | ABC              |   95.67 |   97.04 |
| fgsm     |     0.5 | feature     | B                |   97.45 |   93.83 |
| fgsm     |     0.5 | feature     | ABC              |   91.02 |   93.04 |
| fgsm     |     0.5 | projected   | B                |   96.84 |   84.8  |
| fgsm     |     0.5 | projected   | ABC              |   87.87 |   81.18 |
| fgsm     |     1   | feature     | B                |   97.22 |   91.9  |
| fgsm     |     1   | feature     | ABC              |   89.61 |   90.01 |
| fgsm     |     1   | projected   | B                |   97.22 |   91.9  |
| fgsm     |     1   | projected   | ABC              |   89.61 |   90.01 |
| bim      |     0.1 | feature     | B                |   98.11 |   97.63 |
| bim      |     0.1 | feature     | ABC              |   91.83 |   95.79 |
| bim      |     0.1 | projected   | B                |   98.94 |   98.7  |
| bim      |     0.1 | projected   | ABC              |   95.82 |   98.24 |
| bim      |     0.3 | feature     | B                |   97.01 |   92.23 |
| bim      |     0.3 | feature     | ABC              |   86.56 |   86.42 |
| bim      |     0.3 | projected   | B                |   98.18 |   97.6  |
| bim      |     0.3 | projected   | ABC              |   92.8  |   96.99 |
| bim      |     0.5 | feature     | B                |   96.89 |   81.77 |
| bim      |     0.5 | feature     | ABC              |   84.94 |   73.25 |
| bim      |     0.5 | projected   | B                |   97.15 |   88.53 |
| bim      |     0.5 | projected   | ABC              |   86.23 |   84.95 |
| bim      |     1   | feature     | B                |   96.96 |   77.78 |
| bim      |     1   | feature     | ABC              |   84.81 |   69.45 |
| bim      |     1   | projected   | B                |   96.79 |   76.06 |
| bim      |     1   | projected   | ABC              |   83.81 |   67.06 |
| pgd      |     0.1 | feature     | B                |   98.1  |   97.51 |
| pgd      |     0.1 | feature     | ABC              |   91.8  |   94.45 |
| pgd      |     0.1 | projected   | B                |   98.52 |   98.58 |
| pgd      |     0.1 | projected   | ABC              |   95.29 |   97.86 |
| pgd      |     0.3 | feature     | B                |   96.89 |   87.24 |
| pgd      |     0.3 | feature     | ABC              |   81.94 |   77.12 |
| pgd      |     0.3 | projected   | B                |   98.56 |   98.64 |
| pgd      |     0.3 | projected   | ABC              |   96.53 |   97.7  |
| pgd      |     0.5 | feature     | B                |   96.98 |   76.32 |
| pgd      |     0.5 | feature     | ABC              |   80.89 |   63.23 |
| pgd      |     0.5 | projected   | B                |   97.27 |   80.46 |
| pgd      |     0.5 | projected   | ABC              |   84.49 |   73.67 |
| pgd      |     1   | feature     | B                |   96.95 |   77.87 |
| pgd      |     1   | feature     | ABC              |   81.59 |   66.24 |
| pgd      |     1   | projected   | B                |   96.79 |   76.09 |
| pgd      |     1   | projected   | ABC              |   80.49 |   64.06 |

## False alarms on benign test windows

The attacker edits only its own flows and windows, but a benign window can share a flow with an attacker (the responder's side) and view C's graph passes messages between neighbours:

| attack   |   rung3 clean |   rung3 under ABC |   rung4 clean |   rung4 under ABC |   rung5 clean |   rung5 under ABC |
|:---------|--------------:|------------------:|--------------:|------------------:|--------------:|------------------:|
| fgsm     |         2.822 |             2.697 |          3.22 |             3.107 |         2.429 |             2.373 |
| bim      |         2.822 |             2.677 |          3.22 |             3.09  |         2.429 |             2.366 |
| pgd      |         2.822 |             2.672 |          3.22 |             3.08  |         2.429 |             2.359 |

## Per attack class, PGD

Pooled over folds and seeds (C2 and ToolTransfer rest on few windows):

| class        |   windows |   rung4, A |   rung5, A |   rung4, B |   rung5, B |   rung4, C |   rung5, C |   rung4, ABC |   rung5, ABC |
|:-------------|----------:|-----------:|-----------:|-----------:|-----------:|-----------:|-----------:|-------------:|-------------:|
| Recon        |      3288 |      99.33 |      98.42 |      99.35 |      98.42 |      98.59 |      98.42 |        98.09 |        97.93 |
| C2           |       690 |     100    |      99.32 |      90.92 |      92.51 |      99.66 |     100    |        58.74 |        76.38 |
| BruteForce   |       304 |     100    |     100    |     100    |     100    |     100    |     100    |       100    |       100    |
| DDoS         |       144 |      99.54 |      99.07 |      99.31 |      94.68 |      89.81 |      94.44 |        86.34 |        88.19 |
| ToolTransfer |        51 |     100    |     100    |     100    |      99.35 |     100    |     100    |        99.35 |        99.35 |
