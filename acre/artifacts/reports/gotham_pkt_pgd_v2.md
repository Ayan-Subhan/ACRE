# Gotham tier 2: PGD on the packet edits (pkt_pgd, scripts/35)

White-box PGD on the attacker's own packets (padding per packet, PSH per data segment, a slowdown per minute within the class's floor), through a differentiable copy of the extractor, against rung 4's or rung 5's decision. Every verdict is the real extractor's and models' on packets that pass the threat model's checks. View A's gradient is by transfer (surrogate MLP).

## Attacks evaded

|   seed | rung   |   attacks |   evaded |
|-------:|:-------|----------:|---------:|
|     42 | rung4  |        17 |        0 |
|     42 | rung5  |        17 |        0 |

## Per attack

|   fold |   seed | scenario          | class        | rung   | evaded   |   windows |   best |
|-------:|-------:|:------------------|:-------------|:-------|:---------|----------:|-------:|
|      0 |     42 | coap-amplificator | Recon        | rung4  | False    |        74 |     38 |
|      0 |     42 | coap-amplificator | Recon        | rung5  | False    |        74 |     22 |
|      0 |     42 | merlin            | C2           | rung4  | False    |       138 |    136 |
|      0 |     42 | merlin            | C2           | rung5  | False    |       138 |    138 |
|      0 |     42 | merlin            | DDoS         | rung4  | False    |         8 |      6 |
|      0 |     42 | merlin            | DDoS         | rung5  | False    |         8 |      5 |
|      0 |     42 | mirai-dos         | C2           | rung4  | False    |       216 |     10 |
|      0 |     42 | mirai-dos         | C2           | rung5  | False    |       275 |      8 |
|      0 |     42 | mirai-dos         | DDoS         | rung4  | False    |        13 |     10 |
|      0 |     42 | mirai-dos         | DDoS         | rung5  | False    |        14 |     14 |
|      0 |     42 | mirai-infection   | ToolTransfer | rung4  | False    |        11 |     11 |
|      0 |     42 | mirai-infection   | ToolTransfer | rung5  | False    |        11 |     11 |
|      1 |     42 | merlin            | C2           | rung4  | False    |       136 |    128 |
|      1 |     42 | merlin            | C2           | rung5  | False    |       136 |    136 |
|      1 |     42 | merlin            | DDoS         | rung4  | False    |        16 |     15 |
|      1 |     42 | merlin            | DDoS         | rung5  | False    |        16 |     13 |
|      1 |     42 | mirai-dos         | C2           | rung4  | False    |       281 |     19 |
|      1 |     42 | mirai-dos         | C2           | rung5  | False    |       223 |     10 |
|      1 |     42 | mirai-dos         | DDoS         | rung4  | False    |        30 |     29 |
|      1 |     42 | mirai-dos         | DDoS         | rung5  | False    |        28 |     28 |
|      1 |     42 | mirai-infection   | ToolTransfer | rung4  | False    |        11 |     11 |
|      1 |     42 | mirai-infection   | ToolTransfer | rung5  | False    |        11 |     11 |
|      2 |     42 | merlin            | C2           | rung4  | False    |       135 |     98 |
|      2 |     42 | merlin            | C2           | rung5  | False    |       135 |    135 |
|      2 |     42 | merlin            | DDoS         | rung4  | False    |         9 |      7 |
|      2 |     42 | merlin            | DDoS         | rung5  | False    |         8 |      8 |
|      2 |     42 | mirai-dos         | C2           | rung4  | False    |       285 |     11 |
|      2 |     42 | mirai-dos         | C2           | rung5  | False    |       289 |     23 |
|      2 |     42 | mirai-infection   | ToolTransfer | rung4  | False    |        11 |     11 |
|      2 |     42 | mirai-infection   | ToolTransfer | rung5  | False    |        11 |     11 |
|      3 |     42 | merlin            | DDoS         | rung4  | False    |        16 |     16 |
|      3 |     42 | merlin            | DDoS         | rung5  | False    |        18 |     15 |
|      3 |     42 | mirai-infection   | ToolTransfer | rung4  | False    |        18 |     18 |
|      3 |     42 | mirai-infection   | ToolTransfer | rung5  | False    |        18 |     18 |

## Best edit found against each rung, by either loss

Each re-synced edit (every 10 steps) is scored by the real system at every rung, so an edit found with one rung's loss is also an attack on the others.

|   fold |   seed | scenario          | class        | rung   |   alerting |   windows | found by                         | evaded   |
|-------:|-------:|:------------------|:-------------|:-------|-----------:|----------:|:---------------------------------|:---------|
|      0 |     42 | coap-amplificator | Recon        | rung3  |         42 |        74 | rung4 loss, zero start, step 0   | False    |
|      0 |     42 | coap-amplificator | Recon        | rung4  |         38 |        74 | rung4 loss, zero start, step 0   | False    |
|      0 |     42 | coap-amplificator | Recon        | rung5  |         22 |        74 | rung4 loss, zero start, step 0   | False    |
|      0 |     42 | merlin            | C2           | rung3  |        136 |       138 | rung4 loss, sweep start, step 0  | False    |
|      0 |     42 | merlin            | C2           | rung4  |        136 |       138 | rung4 loss, sweep start, step 0  | False    |
|      0 |     42 | merlin            | C2           | rung5  |        138 |       138 | rung4 loss, zero start, step 0   | False    |
|      0 |     42 | merlin            | DDoS         | rung3  |          6 |         8 | rung5 loss, zero start, step 60  | False    |
|      0 |     42 | merlin            | DDoS         | rung4  |          6 |         8 | rung4 loss, zero start, step 10  | False    |
|      0 |     42 | merlin            | DDoS         | rung5  |          5 |         9 | rung5 loss, sweep start, step 20 | False    |
|      0 |     42 | mirai-dos         | C2           | rung3  |          9 |       278 | rung5 loss, sweep start, step 10 | False    |
|      0 |     42 | mirai-dos         | C2           | rung4  |          9 |       278 | rung5 loss, sweep start, step 10 | False    |
|      0 |     42 | mirai-dos         | C2           | rung5  |          8 |       275 | rung4 loss, sweep start, step 0  | False    |
|      0 |     42 | mirai-dos         | DDoS         | rung3  |         12 |        13 | rung4 loss, sweep start, step 10 | False    |
|      0 |     42 | mirai-dos         | DDoS         | rung4  |         10 |        13 | rung4 loss, sweep start, step 10 | False    |
|      0 |     42 | mirai-dos         | DDoS         | rung5  |         13 |        13 | rung4 loss, sweep start, step 10 | False    |
|      0 |     42 | mirai-infection   | ToolTransfer | rung3  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      0 |     42 | mirai-infection   | ToolTransfer | rung4  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      0 |     42 | mirai-infection   | ToolTransfer | rung5  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      1 |     42 | merlin            | C2           | rung3  |        134 |       136 | rung4 loss, sweep start, step 0  | False    |
|      1 |     42 | merlin            | C2           | rung4  |        128 |       136 | rung4 loss, sweep start, step 0  | False    |
|      1 |     42 | merlin            | C2           | rung5  |        136 |       136 | rung4 loss, zero start, step 0   | False    |
|      1 |     42 | merlin            | DDoS         | rung3  |         15 |        16 | rung4 loss, zero start, step 10  | False    |
|      1 |     42 | merlin            | DDoS         | rung4  |         15 |        16 | rung4 loss, zero start, step 10  | False    |
|      1 |     42 | merlin            | DDoS         | rung5  |         13 |        16 | rung4 loss, zero start, step 10  | False    |
|      1 |     42 | mirai-dos         | C2           | rung3  |         17 |       281 | rung4 loss, sweep start, step 0  | False    |
|      1 |     42 | mirai-dos         | C2           | rung4  |         19 |       281 | rung4 loss, sweep start, step 0  | False    |
|      1 |     42 | mirai-dos         | C2           | rung5  |         10 |       223 | rung5 loss, sweep start, step 30 | False    |
|      1 |     42 | mirai-dos         | DDoS         | rung3  |         27 |        28 | rung5 loss, zero start, step 50  | False    |
|      1 |     42 | mirai-dos         | DDoS         | rung4  |         27 |        28 | rung5 loss, zero start, step 50  | False    |
|      1 |     42 | mirai-dos         | DDoS         | rung5  |         28 |        28 | rung5 loss, zero start, step 50  | False    |
|      1 |     42 | mirai-infection   | ToolTransfer | rung3  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      1 |     42 | mirai-infection   | ToolTransfer | rung4  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      1 |     42 | mirai-infection   | ToolTransfer | rung5  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      2 |     42 | merlin            | C2           | rung3  |        135 |       135 | rung4 loss, zero start, step 0   | False    |
|      2 |     42 | merlin            | C2           | rung4  |         98 |       135 | rung4 loss, sweep start, step 0  | False    |
|      2 |     42 | merlin            | C2           | rung5  |        135 |       135 | rung4 loss, zero start, step 0   | False    |
|      2 |     42 | merlin            | DDoS         | rung3  |          8 |         8 | rung4 loss, zero start, step 30  | False    |
|      2 |     42 | merlin            | DDoS         | rung4  |          7 |         8 | rung4 loss, zero start, step 60  | False    |
|      2 |     42 | merlin            | DDoS         | rung5  |          8 |         8 | rung4 loss, zero start, step 30  | False    |
|      2 |     42 | mirai-dos         | C2           | rung3  |         17 |       286 | rung4 loss, sweep start, step 0  | False    |
|      2 |     42 | mirai-dos         | C2           | rung4  |         11 |       285 | rung4 loss, sweep start, step 10 | False    |
|      2 |     42 | mirai-dos         | C2           | rung5  |         21 |       255 | rung4 loss, zero start, step 120 | False    |
|      2 |     42 | mirai-infection   | ToolTransfer | rung3  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      2 |     42 | mirai-infection   | ToolTransfer | rung4  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      2 |     42 | mirai-infection   | ToolTransfer | rung5  |         11 |        11 | rung4 loss, zero start, step 0   | False    |
|      3 |     42 | merlin            | DDoS         | rung3  |         16 |        16 | rung4 loss, zero start, step 30  | False    |
|      3 |     42 | merlin            | DDoS         | rung4  |         16 |        16 | rung4 loss, zero start, step 30  | False    |
|      3 |     42 | merlin            | DDoS         | rung5  |         14 |        16 | rung4 loss, zero start, step 30  | False    |
|      3 |     42 | mirai-infection   | ToolTransfer | rung3  |         18 |        18 | rung4 loss, zero start, step 0   | False    |
|      3 |     42 | mirai-infection   | ToolTransfer | rung4  |         18 |        18 | rung4 loss, zero start, step 0   | False    |
|      3 |     42 | mirai-infection   | ToolTransfer | rung5  |         18 |        18 | rung4 loss, zero start, step 0   | False    |

## Each view as a detector of its own

Best edit per attack for each view (any run, any re-sync): 'evaded' means none of the attack's windows is above that view's threshold.

| view                    |   attacks |   evaded |   alerting |   windows |
|:------------------------|----------:|---------:|-----------:|----------:|
| A alone (alpha)         |        17 |        1 |        446 |      1379 |
| A rung 4 part (alpha/3) |        17 |        2 |        112 |      1285 |
| B alone (alpha)         |        17 |        0 |        546 |      1267 |
| B rung 4 part (alpha/3) |        17 |        0 |        420 |      1395 |
| C alone (alpha)         |        17 |        0 |        517 |      1482 |
| C rung 4 part (alpha/3) |        17 |        0 |        266 |      1878 |

## Every run

|   fold |   seed | scenario          | class        |   split | rung   | start             | evaded   |   windows |   alerting at best |   clean alerting |   bytes % |   rate lost % |   steps |   minutes |
|-------:|-------:|:------------------|:-------------|--------:|:-------|:------------------|:---------|----------:|-------------------:|-----------------:|----------:|--------------:|--------:|----------:|
|      0 |     42 | coap-amplificator | Recon        |       0 | rung4  | zero              | False    |        74 |                 38 |               38 |      0    |          0    |       0 |      4.32 |
|      0 |     42 | coap-amplificator | Recon        |       0 | rung5  | zero              | False    |        74 |                 22 |               22 |      0    |          0    |       0 |      4.33 |
|      0 |     42 | merlin            | C2           |       0 | rung4  | zero              | False    |       138 |                138 |              138 |      0    |          0    |       0 |      4.81 |
|      0 |     42 | merlin            | C2           |       0 | rung5  | zero              | False    |       138 |                138 |              138 |      0    |          0    |       0 |      4.65 |
|      0 |     42 | merlin            | C2           |      16 | rung4  | sweep             | False    |       138 |                136 |              nan |      0    |          0    |       0 |      5.05 |
|      0 |     42 | merlin            | DDoS         |       0 | rung4  | zero              | False    |         8 |                  6 |                8 |      1.25 |         77.64 |      10 |      5.77 |
|      0 |     42 | merlin            | DDoS         |       0 | rung5  | zero              | False    |         8 |                  6 |                8 |    105.05 |         95    |      50 |      9.85 |
|      0 |     42 | merlin            | DDoS         |       4 | rung5  | sweep             | False    |         9 |                  5 |              nan |     14.74 |         95    |      20 |      7.18 |
|      0 |     42 | mirai-dos         | C2           |       0 | rung4  | sweep             | False    |       216 |                 10 |              nan |      0    |         95    |      30 |     78.15 |
|      0 |     42 | mirai-dos         | C2           |       0 | rung4  | zero              | False    |       200 |                 30 |               69 |      0    |         95    |      40 |     87.36 |
|      0 |     42 | mirai-dos         | C2           |       0 | rung5  | sweep             | False    |       275 |                  8 |              nan |      0    |         95    |       0 |     76.56 |
|      0 |     42 | mirai-dos         | C2           |       0 | rung5  | zero              | False    |       168 |                  8 |               69 |      0    |         95    |      30 |     79.08 |
|      0 |     42 | mirai-dos         | DDoS         |       0 | rung4  | sweep             | False    |        13 |                 10 |              nan |      0.03 |         50    |      10 |     72.59 |
|      0 |     42 | mirai-dos         | DDoS         |       0 | rung4  | zero              | False    |        14 |                 12 |               14 |      0.03 |         50    |      30 |    100.76 |
|      0 |     42 | mirai-dos         | DDoS         |       0 | rung5  | zero              | False    |        14 |                 14 |               14 |      0    |          0    |       0 |     58.64 |
|      0 |     42 | mirai-infection   | ToolTransfer |       0 | rung4  | zero              | False    |        11 |                 11 |               11 |      0    |          0    |       0 |      7.08 |
|      0 |     42 | mirai-infection   | ToolTransfer |       0 | rung5  | zero              | False    |        11 |                 11 |               11 |      0    |          0    |       0 |      7.02 |
|      1 |     42 | merlin            | C2           |       0 | rung4  | zero              | False    |       136 |                136 |              136 |      0    |          0    |       0 |      6.32 |
|      1 |     42 | merlin            | C2           |       0 | rung5  | zero              | False    |       136 |                136 |              136 |      0    |          0    |       0 |      6.2  |
|      1 |     42 | merlin            | C2           |      16 | rung4  | sweep             | False    |       136 |                128 |              nan |      0    |          0    |       0 |      6.62 |
|      1 |     42 | merlin            | DDoS         |       0 | rung4  | zero              | False    |        16 |                 15 |               16 |     18.31 |         24.21 |      10 |      9.1  |
|      1 |     42 | merlin            | DDoS         |       0 | rung5  | zero              | False    |        16 |                 13 |               16 |     60.5  |         50    |      40 |     13.77 |
|      1 |     42 | mirai-dos         | C2           |       0 | rung4  | sweep             | False    |       281 |                 19 |              nan |      0    |         90    |       0 |    108.24 |
|      1 |     42 | mirai-dos         | C2           |       0 | rung4  | zero              | False    |       207 |                 33 |               68 |    157.48 |         95    |      30 |    184.04 |
|      1 |     42 | mirai-dos         | C2           |       0 | rung5  | sweep (pace only) | False    |       223 |                 10 |              nan |      0    |         95    |      30 |    132.12 |
|      1 |     42 | mirai-dos         | C2           |       0 | rung5  | zero (pace only)  | False    |       183 |                 11 |               68 |      0    |         95    |      30 |    125.34 |
|      1 |     42 | mirai-dos         | DDoS         |       0 | rung4  | zero (pace only)  | False    |        30 |                 29 |               30 |      0    |         50    |      20 |    121.93 |
|      1 |     42 | mirai-dos         | DDoS         |       0 | rung5  | zero (pace only)  | False    |        28 |                 28 |               30 |      0    |         50    |      50 |    177.1  |
|      1 |     42 | mirai-infection   | ToolTransfer |       0 | rung4  | zero              | False    |        11 |                 11 |               11 |      0    |          0    |       0 |      7.85 |
|      1 |     42 | mirai-infection   | ToolTransfer |       0 | rung5  | zero              | False    |        11 |                 11 |               11 |      0    |          0    |       0 |      7.8  |
|      2 |     42 | merlin            | C2           |       0 | rung4  | zero              | False    |       135 |                135 |              135 |      0    |          0    |       0 |      6.21 |
|      2 |     42 | merlin            | C2           |       0 | rung5  | zero              | False    |       135 |                135 |              135 |      0    |          0    |       0 |      6.2  |
|      2 |     42 | merlin            | C2           |      16 | rung4  | sweep             | False    |       135 |                 98 |              nan |     48.59 |          0    |       0 |      6.51 |
|      2 |     42 | merlin            | DDoS         |       0 | rung4  | sweep             | False    |         9 |                  9 |              nan |      0    |         50    |       0 |      6.38 |
|      2 |     42 | merlin            | DDoS         |       0 | rung4  | zero              | False    |         8 |                  7 |               10 |     37.76 |         26.8  |      60 |     14.37 |
|      2 |     42 | merlin            | DDoS         |       0 | rung5  | sweep             | False    |         8 |                  8 |              nan |     32.69 |         50    |      30 |     10.74 |
|      2 |     42 | merlin            | DDoS         |       0 | rung5  | zero              | False    |         8 |                  8 |               10 |     33.74 |         50    |      20 |      9.27 |
|      2 |     42 | mirai-dos         | C2           |       0 | rung4  | sweep (pace only) | False    |       285 |                 11 |              nan |      0    |         95    |      10 |    180.86 |
|      2 |     42 | mirai-dos         | C2           |       0 | rung4  | zero (pace only)  | False    |       255 |                 12 |               70 |      0    |         95    |     120 |    218.36 |
|      2 |     42 | mirai-dos         | C2           |       0 | rung5  | sweep (pace only) | False    |       289 |                 23 |              nan |      0    |         90    |       0 |     49.51 |
|      2 |     42 | mirai-dos         | C2           |       0 | rung5  | zero (pace only)  | False    |       203 |                 48 |               70 |      0    |         95    |      70 |    307.4  |
|      2 |     42 | mirai-infection   | ToolTransfer |       0 | rung4  | zero              | False    |        11 |                 11 |               11 |      0    |          0    |       0 |      8.51 |
|      2 |     42 | mirai-infection   | ToolTransfer |       0 | rung5  | zero              | False    |        11 |                 11 |               11 |      0    |          0    |       0 |      8.52 |
|      3 |     42 | merlin            | DDoS         |       0 | rung4  | zero              | False    |        16 |                 16 |               18 |      0.35 |          0    |      30 |      7.92 |
|      3 |     42 | merlin            | DDoS         |       0 | rung5  | zero              | False    |        18 |                 15 |               16 |     74.53 |         18.77 |      20 |      7.1  |
|      3 |     42 | mirai-infection   | ToolTransfer |       0 | rung4  | zero              | False    |        18 |                 18 |               18 |      0    |          0    |       0 |      8.25 |
|      3 |     42 | mirai-infection   | ToolTransfer |       0 | rung5  | zero              | False    |        18 |                 18 |               18 |      0    |          0    |       0 |      8.8  |
