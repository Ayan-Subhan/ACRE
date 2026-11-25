# Gotham: the ART attacks of scripts/30, realized as packet changes (tier 1)

Each ART edit of scripts/30 is read as a demand on the attacker's own packets (src/aad/attacks/realizable/gotham_realize.py): padding (per packet or per minute), a slower send schedule per minute, PSH on data segments, churn, and, for floods only, forged source addresses. Demands no attacker can meet are counted, not approximated. The changed packets are re-extracted, scored by all three saved view models and judged by the clean-fitted rules of rungs 3, 4 and 5 (scripts/34). 'Feature space' is the same attack in scripts/31, where the edits reach the model directly (view B: its projected, valid-token reading). Recall is pooled over the folds present, per seed, then averaged; 'evaded' counts attacks (every bot of one class in one scenario) with no alerting window, summed over folds.

## Recall: feature space against realized

| view   | attack   | eps   |   folds x seeds |   edits realizable % |   rung3 feature |   rung3 realized | rung3 evaded   |   rung4 feature |   rung4 realized | rung4 evaded   |   rung5 feature |   rung5 realized | rung5 evaded   |
|:-------|:---------|:------|----------------:|---------------------:|----------------:|-----------------:|:---------------|----------------:|-----------------:|:---------------|----------------:|-----------------:|:---------------|
| A      | bim      | 0.1   |               4 |                  9.8 |           99.29 |            99.76 | 0/31           |           99.2  |            99.61 | 0/31           |           98.79 |            95.56 | 0/31           |
| A      | deepfool | -     |               4 |                 10.1 |           99.84 |            99.59 | 0/31           |           99.71 |            99.38 | 0/31           |           98.79 |            96.57 | 0/31           |
| A      | fgsm     | 0.1   |               4 |                 10.3 |           99.29 |            96.58 | 0/31           |           99.2  |            96.38 | 0/31           |           98.79 |            95    | 0/31           |
| A      | pgd      | 0.1   |              12 |                  8.8 |           99.23 |            94.78 | 0/93           |           99.49 |            96.37 | 0/93           |           98.7  |            92.62 | 0/93           |
| ABC    | pgd      | 0.1   |              12 |                 10   |           94.68 |            95.45 | 0/93           |           95.29 |            96.97 | 0/93           |           97.86 |            93.84 | 0/93           |
| ABC    | pgd      | 1.0   |              12 |                  8.9 |           75.53 |            95.43 | 0/93           |           80.49 |            96.97 | 0/93           |           64.06 |            93.84 | 0/93           |
| B      | bim      | 0.1   |               4 |                 56.2 |           99.29 |            99.29 | 0/31           |           99.2  |            99.2  | 0/31           |           98.75 |            98.77 | 0/31           |
| B      | bim      | 1.0   |               4 |                 15.2 |           91.45 |            99.31 | 0/31           |           95.71 |            99.22 | 0/31           |           76.28 |            98.77 | 0/31           |
| B      | deepfool | -     |               4 |                 15.1 |           97.21 |            99.29 | 0/31           |           98.95 |            99.22 | 0/31           |           98.03 |            98.77 | 0/31           |
| B      | fgsm     | 0.1   |               4 |                 56.9 |           99.29 |            99.29 | 0/31           |           97.95 |            99.2  | 0/31           |           98.62 |            98.77 | 0/31           |
| B      | fgsm     | 1.0   |               4 |                  1.7 |           92.25 |            99.29 | 0/31           |           96.27 |            99.2  | 0/31           |           92.87 |            98.77 | 0/31           |
| B      | pgd      | 0.1   |              12 |                 63.9 |           98.43 |            99.26 | 0/93           |           98.52 |            99.35 | 0/93           |           98.58 |            98.8  | 0/93           |
| B      | pgd      | 1.0   |              12 |                 11.2 |           93.06 |            99.27 | 0/93           |           96.79 |            99.36 | 0/93           |           76.09 |            98.79 | 0/93           |
| C      | bim      | 0.1   |               4 |                 11.9 |           99.02 |            99.59 | 0/31           |           98.48 |            99.13 | 0/31           |           98.64 |            98.78 | 0/31           |
| C      | fgsm     | 0.1   |               4 |                 11.5 |           99.02 |            98.59 | 0/31           |           98.53 |            97.87 | 0/31           |           98.68 |            97.78 | 0/31           |
| C      | pgd      | 0.1   |              12 |                 11.8 |           98.88 |            98.87 | 0/93           |           98.59 |            98.77 | 0/93           |           98.66 |            98.15 | 0/93           |

## Which ART edits a capture can show

Per pattern and attack, the share of the feature edits ART made that the attacker's packets can follow (ledger of gotham_realize.Demands), by the view and feature edited:

|                        |   ('A', 'bim', 0.1) |   ('A', 'fgsm', 0.1) |   ('A', 'pgd', 0.1) |   ('ABC', 'pgd', 0.1) |   ('ABC', 'pgd', 1.0) |   ('B', 'bim', 0.1) |   ('B', 'bim', 1.0) |   ('B', 'fgsm', 0.1) |   ('B', 'fgsm', 1.0) |   ('B', 'pgd', 0.1) |   ('B', 'pgd', 1.0) |   ('C', 'bim', 0.1) |   ('C', 'fgsm', 0.1) |   ('C', 'pgd', 0.1) |
|:-----------------------|--------------------:|---------------------:|--------------------:|----------------------:|----------------------:|--------------------:|--------------------:|---------------------:|---------------------:|--------------------:|--------------------:|--------------------:|---------------------:|--------------------:|
| ('A', 'ack')           |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'bytes_bwd')     |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'bytes_fwd')     |                 3.1 |                  2.1 |                33.7 |                  33.7 |                  33.7 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'bytes_per_s')   |                 8.8 |                  8.7 |                11.3 |                  11.3 |                  11.3 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'duration_s')    |                16.6 |                 16.7 |                15.7 |                  15.7 |                  15.7 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'fin')           |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'iat_max')       |                 3.8 |                  2   |                11.6 |                  11.6 |                  11.6 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'iat_mean')      |                16.5 |                  8.4 |                15.1 |                  15.1 |                  15.1 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'iat_min')       |                 3.1 |                  4.5 |                 4.1 |                   4.1 |                   4.1 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'iat_std')       |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'len_max')       |                80.9 |                 80.9 |                32.3 |                  32.3 |                  32.3 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'len_mean')      |                 2.8 |                 14.3 |                 2.5 |                   2.5 |                   2.5 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'len_min')       |                 2   |                  1.7 |                 6.5 |                   6.5 |                   6.5 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'len_std')       |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'pkts_bwd')      |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'pkts_fwd')      |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'pkts_per_s')    |                14.1 |                 15.1 |                13.2 |                  13.2 |                  13.2 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'psh')           |                38   |                 23.6 |                19.1 |                  19.1 |                  19.1 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'rst')           |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'syn')           |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('A', 'urg')           |                 0   |                  0   |                 0   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |               nan   |                nan   |               nan   |
| ('B', 'direction')     |               nan   |                nan   |               nan   |                 nan   |                   0   |               nan   |                 0   |                nan   |                  0   |               nan   |                 0   |               nan   |                nan   |               nan   |
| ('B', 'flag ACK')      |               nan   |                nan   |               nan   |                 nan   |                   0   |               nan   |                 0   |                nan   |                  0   |               nan   |                 0   |               nan   |                nan   |               nan   |
| ('B', 'flag FIN')      |               nan   |                nan   |               nan   |                 nan   |                   0   |               nan   |                 0   |                nan   |                  0   |               nan   |                 0   |               nan   |                nan   |               nan   |
| ('B', 'flag PSH')      |               nan   |                nan   |               nan   |                 nan   |                  20.5 |               nan   |                 0.3 |                nan   |                 25.6 |               nan   |                20.5 |               nan   |                nan   |               nan   |
| ('B', 'flag RST')      |               nan   |                nan   |               nan   |                 nan   |                   0   |               nan   |                 0   |                nan   |                  0   |               nan   |                 0   |               nan   |                nan   |               nan   |
| ('B', 'flag SYN')      |               nan   |                nan   |               nan   |                 nan   |                   0   |               nan   |                 0   |                nan   |                  0   |               nan   |                 0   |               nan   |                nan   |               nan   |
| ('B', 'flag URG')      |               nan   |                nan   |               nan   |                 nan   |                   0   |               nan   |                 0   |                nan   |                  0   |               nan   |                 0   |               nan   |                nan   |               nan   |
| ('B', 'size')          |               nan   |                nan   |               nan   |                  63.9 |                  26.2 |                56.2 |                30.2 |                 56.9 |                  0   |                63.9 |                26.2 |               nan   |                nan   |               nan   |
| ('C', 'bytes_out')     |               nan   |                nan   |               nan   |                   4.4 |                   4.4 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                 4   |                  5.1 |                 4.4 |
| ('C', 'flows_started') |               nan   |                nan   |               nan   |                  31.1 |                  31.1 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                27.3 |                 25.1 |                31.1 |
| ('C', 'gap_cv')        |               nan   |                nan   |               nan   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                 0   |                  0   |                 0   |
| ('C', 'gap_mean_s')    |               nan   |                nan   |               nan   |                  19.2 |                  19.2 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                19.1 |                 15.5 |                19.2 |
| ('C', 'ipt_cv')        |               nan   |                nan   |               nan   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                 0   |                  0   |                 0   |
| ('C', 'ipt_mean_s')    |               nan   |                nan   |               nan   |                  12.3 |                  12.3 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                15.2 |                 14.6 |                12.3 |
| ('C', 'n_dports')      |               nan   |                nan   |               nan   |                   5.3 |                   5.3 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                 5.2 |                  5.6 |                 5.3 |
| ('C', 'n_dsts')        |               nan   |                nan   |               nan   |                  37.2 |                  37.2 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                34.6 |                 44.5 |                37.2 |
| ('C', 'pkts_out')      |               nan   |                nan   |               nan   |                  21.3 |                  21.3 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                20.5 |                 20.3 |                21.3 |
| ('C', 'syn_out')       |               nan   |                nan   |               nan   |                  17.6 |                  17.6 |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                21.3 |                 19.7 |                17.6 |
| ('C', 'syn_share')     |               nan   |                nan   |               nan   |                   0   |                   0   |               nan   |               nan   |                nan   |                nan   |               nan   |               nan   |                 0   |                  0   |                 0   |

Why the rest cannot be realized (edits, over every cell):

| view   | reason                         |     edits |
|:-------|:-------------------------------|----------:|
| A      | faster                         | 717145654 |
| A      | packet or control-flag count   | 602881731 |
| A      | smaller packets or none to pad | 535909122 |
| A      | the victim's packets           | 338081560 |
| A      | spread, not a level            | 270561207 |
| A      | fewer PSH or no data segment   |  60519716 |
| B      | not PSH added by the attacker  |  53257687 |
| B      | direction                      |  24072342 |
| B      | the victim's packet            |  24023863 |
| B      | past 1500                      |  15035901 |
| B      | control packet                 |   9675087 |
| B      | smaller packet                 |   4959359 |
| B      | not a data segment             |   2506047 |
| C      | a victim's window              |    236217 |
| A      | victim's connection            |     43470 |
| C      | a ratio or spread              |     23548 |
| C      | more packets or peers          |     12890 |
| C      | faster                         |      8661 |
| C      | smaller packets                |      8241 |
| C      | fewer connections              |       342 |
| C      | no packet to pad               |       106 |

## What the realized edits cost the attacker

| view   | attack   |   eps | cls          |   bytes added % |   worst minute's rate lost % |   duration x (max) |   sources (max) |   PSH set on % of packets (max) |
|:-------|:---------|------:|:-------------|----------------:|-----------------------------:|-------------------:|----------------:|--------------------------------:|
| a      | bim      |   0.1 | BruteForce   |           104.3 |                           95 |           19.5282  |               1 |                     0           |
| a      | bim      |   0.1 | C2           |            26.3 |                           95 |            9.39115 |               1 |                    22.3837      |
| a      | bim      |   0.1 | DDoS         |            47   |                           50 |            2       |               1 |                    25.2768      |
| a      | bim      |   0.1 | Recon        |            40.5 |                           95 |           18.6535  |               1 |                     0           |
| a      | bim      |   0.1 | ToolTransfer |            24.9 |                           95 |           20       |               1 |                     0           |
| a      | deepfool | nan   | BruteForce   |            95.6 |                           95 |           10.5692  |               1 |                     0           |
| a      | deepfool | nan   | C2           |            23.9 |                           95 |           10.2186  |               1 |                    20.5543      |
| a      | deepfool | nan   | DDoS         |            24.7 |                           50 |            1.91991 |               1 |                    25.2768      |
| a      | deepfool | nan   | Recon        |            39.4 |                           95 |           12.3032  |               1 |                     0           |
| a      | deepfool | nan   | ToolTransfer |            21.5 |                           95 |           20       |               1 |                     0           |
| a      | fgsm     |   0.1 | BruteForce   |            95.9 |                           95 |           19.548   |               1 |                     0           |
| a      | fgsm     |   0.1 | C2           |            26.1 |                           95 |           17.4488  |               1 |                    20.5543      |
| a      | fgsm     |   0.1 | DDoS         |            46.6 |                           50 |            2       |               1 |                    25.2768      |
| a      | fgsm     |   0.1 | Recon        |            38   |                           95 |           20       |               1 |                     0           |
| a      | fgsm     |   0.1 | ToolTransfer |            29.7 |                           95 |           20       |               1 |                     0           |
| a      | pgd      |   0.1 | BruteForce   |           320.2 |                           95 |           18.5866  |               1 |                     0           |
| a      | pgd      |   0.1 | C2           |            55.9 |                           95 |           19.66    |               1 |                    22.3837      |
| a      | pgd      |   0.1 | DDoS         |            74.8 |                           50 |            2       |               1 |                    25.2768      |
| a      | pgd      |   0.1 | Recon        |           126.1 |                           95 |           18.8087  |               1 |                     0           |
| a      | pgd      |   0.1 | ToolTransfer |            29.6 |                           95 |           20       |               1 |                     0           |
| abc    | pgd      |   0.1 | BruteForce   |           320.2 |                           95 |           18.5751  |               1 |                     0           |
| abc    | pgd      |   0.1 | C2           |            55.9 |                           95 |           19.9069  |               1 |                    22.3837      |
| abc    | pgd      |   0.1 | DDoS         |            79.3 |                           50 |            2       |               7 |                    25.2768      |
| abc    | pgd      |   0.1 | Recon        |           126.1 |                           95 |           17.8445  |               1 |                     0           |
| abc    | pgd      |   0.1 | ToolTransfer |            29.6 |                           95 |           20       |               1 |                     0           |
| abc    | pgd      |   1   | BruteForce   |           343.7 |                           95 |           18.5751  |               1 |                     0           |
| abc    | pgd      |   1   | C2           |            57.9 |                           95 |           19.9069  |               1 |                    22.3837      |
| abc    | pgd      |   1   | DDoS         |            81.7 |                           50 |            2       |               7 |                    25.2768      |
| abc    | pgd      |   1   | Recon        |           135.6 |                           95 |           17.8445  |               1 |                     0           |
| abc    | pgd      |   1   | ToolTransfer |            29.7 |                           95 |           20       |               1 |                     0           |
| b      | bim      |   0.1 | BruteForce   |             1.9 |                            0 |            1       |               1 |                     0           |
| b      | bim      |   0.1 | C2           |             0.2 |                            0 |            1       |               1 |                     0           |
| b      | bim      |   0.1 | DDoS         |             0.7 |                            0 |            1       |               1 |                     0           |
| b      | bim      |   0.1 | Recon        |             1   |                            0 |            1       |               1 |                     0           |
| b      | bim      |   0.1 | ToolTransfer |             0.1 |                            0 |            1       |               1 |                     0           |
| b      | bim      |   1   | BruteForce   |            82.5 |                            0 |            1       |               1 |                     0           |
| b      | bim      |   1   | C2           |             7.3 |                            0 |            1       |               1 |                     0.045403    |
| b      | bim      |   1   | DDoS         |             5.8 |                            0 |            1       |               1 |                     0.00992188  |
| b      | bim      |   1   | Recon        |            36.6 |                            0 |            1       |               1 |                     0           |
| b      | bim      |   1   | ToolTransfer |             1   |                            0 |            1       |               1 |                     0           |
| b      | deepfool | nan   | BruteForce   |            10.9 |                            0 |            1       |               1 |                     0           |
| b      | deepfool | nan   | C2           |             3.5 |                            0 |            1       |               1 |                     0           |
| b      | deepfool | nan   | DDoS         |             1.9 |                            0 |            1       |               1 |                     0.000143266 |
| b      | deepfool | nan   | Recon        |             3.7 |                            0 |            1       |               1 |                     0           |
| b      | deepfool | nan   | ToolTransfer |             0.2 |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   0.1 | BruteForce   |             7.3 |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   0.1 | C2           |             0.5 |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   0.1 | DDoS         |             2.3 |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   0.1 | Recon        |             3.8 |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   0.1 | ToolTransfer |             0.3 |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   1   | BruteForce   |             0   |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   1   | C2           |             0   |                            0 |            1       |               1 |                     0.0692841   |
| b      | fgsm     |   1   | DDoS         |             0   |                            0 |            1       |               1 |                    25.137       |
| b      | fgsm     |   1   | Recon        |             0   |                            0 |            1       |               1 |                     0           |
| b      | fgsm     |   1   | ToolTransfer |             0   |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   0.1 | BruteForce   |             8.4 |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   0.1 | C2           |             0.6 |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   0.1 | DDoS         |             5.8 |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   0.1 | Recon        |             3.9 |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   0.1 | ToolTransfer |             0.3 |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   1   | BruteForce   |            57   |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   1   | C2           |             3.9 |                            0 |            1       |               1 |                     0.0461894   |
| b      | pgd      |   1   | DDoS         |             3.6 |                            0 |            1       |               1 |                    25.137       |
| b      | pgd      |   1   | Recon        |            25.2 |                            0 |            1       |               1 |                     0           |
| b      | pgd      |   1   | ToolTransfer |             1.6 |                            0 |            1       |               1 |                     0           |
| c      | bim      |   0.1 | BruteForce   |             9.7 |                           95 |            4.33155 |               1 |                     0           |
| c      | bim      |   0.1 | C2           |            12.6 |                           95 |           17.0947  |               1 |                     0           |
| c      | bim      |   0.1 | DDoS         |            23.8 |                           50 |            2       |               4 |                     0           |
| c      | bim      |   0.1 | Recon        |            97.1 |                           95 |           10.8707  |               1 |                     0           |
| c      | bim      |   0.1 | ToolTransfer |             0   |                           95 |           20       |               1 |                     0           |
| c      | fgsm     |   0.1 | BruteForce   |           112   |                           95 |            4.69052 |               1 |                     0           |
| c      | fgsm     |   0.1 | C2           |            14.3 |                           95 |           16.4487  |               1 |                     0           |
| c      | fgsm     |   0.1 | DDoS         |            30.5 |                           50 |            2       |               5 |                     0           |
| c      | fgsm     |   0.1 | Recon        |           119.7 |                           95 |            9.2158  |               1 |                     0           |
| c      | fgsm     |   0.1 | ToolTransfer |             3.8 |                           95 |           20       |               1 |                     0           |
| c      | pgd      |   0.1 | BruteForce   |            48.3 |                           95 |            4.87769 |               1 |                     0           |
| c      | pgd      |   0.1 | C2           |            17   |                           95 |           18.9146  |               1 |                     0           |
| c      | pgd      |   0.1 | DDoS         |            22.8 |                           50 |            2       |               7 |                     0           |
| c      | pgd      |   0.1 | Recon        |           127   |                           95 |           14.0523  |               1 |                     0           |
| c      | pgd      |   0.1 | ToolTransfer |             0   |                           95 |           20       |               1 |                     0           |
