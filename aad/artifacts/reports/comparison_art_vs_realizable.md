# Adversarial results side by side: AAD (CICIoT2023), the Gotham ladder under ART, and Gotham under packet-space attacks

Written Nov 23, 2026; part 4 added Nov 25. It collects four result sets already in `artifacts/reports/`. No new runs were made, apart from one cost correction to part 3 (noted there).

| Part | System | Attack | Space | Source |
|---|---|---|---|---|
| 1 | **AAD implementation** on CICIoT2023: the MLP / CNN / LSTM NIDS, plus the validator gate (M2, M3) | ART FGSM, BIM, PGD, DeepFool | feature space (unrealizable) | `table4_evasion.md`, `table5_validator.md` |
| 2 | **Gotham ladder** (this implementation): view models A (LightGBM), B (Transformer) and C (GNN), fused by rungs 3, 4 and 5 | ART FGSM, BIM, PGD, DeepFool (scripts 30, 31) | feature space (unrealizable) | `gotham_art_rung45.md` |
| 3 | **Gotham ladder** | padding, slowing and connection churn applied to the attacker's real packets, then re-extracted (script 33) | packet space (realizable), black-box | `gotham_realizable.md` |
| 4 | **Gotham ladder** | the part 2 ART edits, realized as changes to the attacker's packets (script 34, tier 1) | packet space (realizable), ART-guided | `gotham_art_realized.md` |

**The numbers are not on one scale.** Read each part on its own terms:

- **Part 1** scores single flow rows. *Evasion* is the share of correctly detected attack rows that the attack flips to benign. One model is attacked at a time, on 5,000 test rows.
- **Parts 2 and 3** score host windows: one host over one minute, all its traffic.
  - **Recall** is the share of the held-out fold's attack windows that alert, at a false-alarm budget of 1% calibrated on clean data.
  - It is pooled over 4 device-held-out folds, with the mean of 3 seeds.
  - *Worst* is the worst fold.
- **Part 3** also counts **attacks evaded**. An attack is every bot of one class in one scenario, 31 in all. It is evaded only if none of its windows alerts.

---

## 1. AAD implementation (CICIoT2023) against unrealizable ART attacks

### 1a. Clean baseline (Table III)

| model | accuracy % | recall % | FPR % |
|---|---:|---:|---:|
| MLP | 94.75 | 92.17 | 1.83 |
| CNN | 94.82 | 92.98 | 2.74 |
| LSTM | 94.03 | 91.74 | 2.95 |

### 1b. The NIDS alone under white-box ART (Table IV)

Detection is on 5,000 true-attack rows (the same rows in every cell), eps 0.1.

| model | attack | detection clean % | detection under attack % | evasion % |
|---|---|---:|---:|---:|
| MLP | FGSM | 92.12 | 60.38 | 36.97 |
| MLP | BIM | 92.12 | 38.28 | 58.45 |
| MLP | PGD | 92.12 | 34.00 | 63.11 |
| MLP | DeepFool | 92.12 | 14.74 | 91.34 |
| CNN | FGSM | 93.16 | 43.96 | 53.33 |
| CNN | BIM | 93.16 | 3.26 | 96.50 |
| CNN | PGD | 93.16 | **0.22** | **99.76** |
| CNN | DeepFool | 93.16 | 7.56 | 98.45 |
| LSTM | FGSM | 91.46 | 79.54 | 17.41 |
| LSTM | BIM | 91.46 | 56.96 | 37.74 |
| LSTM | PGD | 91.46 | 48.84 | 46.60 |
| LSTM | DeepFool | 91.46 | 26.08 | 79.88 |

The base paper (Verma et al.) reports the following accuracy under attack. This run's figure is the worst attack per model.

| model | paper | this run |
|---|---:|---:|
| MLP | 24.95 | 14.74 |
| CNN | 49.76 | 0.22 |
| LSTM | 4.89 | 26.08 |

### 1c. With the validator gate in front (Table V)

- **Catch %** is the share of adversarial rows the validator rejects.
- **Pass-and-evade %** is the attacker's real success: the row passes the validator and the model calls it benign.

| attack × model | catch % | evade the model alone % | pass-and-evade % |
|---|---:|---:|---:|
| FGSM × MLP | 99.94 | 39.62 | 0.04 |
| FGSM × CNN | 100.00 | 56.04 | 0.00 |
| FGSM × LSTM | 99.98 | 20.46 | 0.02 |
| BIM × MLP | 99.98 | 61.72 | 0.02 |
| BIM × CNN | 100.00 | 96.74 | 0.00 |
| BIM × LSTM | 99.98 | 43.04 | 0.02 |
| PGD × MLP | 99.98 | 66.00 | 0.02 |
| PGD × CNN | 100.00 | 99.78 | 0.00 |
| PGD × LSTM | 99.98 | 51.16 | 0.02 |
| DeepFool × MLP | 99.98 | 85.26 | 0.02 |
| DeepFool × CNN | 100.00 | 92.44 | 0.00 |
| DeepFool × LSTM | 99.98 | 73.92 | 0.02 |

The validator's cost:
- **Benign:** it rejects 1.01% of clean benign test rows.
- **Clean attacks:** it rejects 39.93% of clean attack rows, so only about 59.9% of a catch can be put down to the perturbation.
- **Why ART fails here:** ART's rows break range, integrality and dependency rules no real flow breaks. That is the sense in which they are unrealizable.

### 1d. For reference: AAD against realizable attacks (M4, Tables IV-c and IV-d)

This is the AAD-side counterpart of part 3. Cells are pass-and-evade %.

The same ART rows, repaired to the nearest traffic an attacker could send (spec C):

| attack × model | evasion before repair % | evasion after repair % | pass-and-evade after repair % |
|---|---:|---:|---:|
| PGD × MLP | 62.64 | 7.97 | 7.41 |
| PGD × CNN | 99.85 | 10.81 | 9.99 |
| PGD × LSTM | 48.03 | 13.58 | 11.78 |
| DeepFool × CNN | 100.00 | 1.37 | 1.37 |

Realizable attackers by knowledge tier. A row counts only if it fools all three models and passes the validator.

| attacker | tier | spec A | spec B | spec C |
|---|---|---:|---:|---:|
| `feat_pgd_ens` | white box | 7.17 | 21.00 | 38.95 |
| `prim_pgd_ens` (physical knobs) | white box | 3.10 | 5.11 | 21.67 |
| `greybox` | grey box | 0.60 | 0.95 | 9.60 |
| `blackbox` | black box | 3.29 | 3.71 | 15.06 |

---

## 2. Gotham ladder against unrealizable ART attacks (scripts 30 and 31)

### 2a. Each view model on its own

This is the share of the attacker's flows (views A and B) or attack windows (view C) that the model still calls attack. It is the mean over folds and seeds.

| view model | attack | eps | clean % | under attack % | B projected to valid tokens % |
|---|---|---|---:|---:|---:|
| A LightGBM (by transfer) | FGSM | 0.1 | 99.98 | 59.20 | |
| A LightGBM | BIM | 0.1 | 99.98 | 56.44 | |
| A LightGBM | PGD | 0.1 | 99.98 | 56.48 | |
| A LightGBM | DeepFool | – | 99.98 | **18.40** | |
| B Transformer | FGSM | 0.1 | 99.88 | 93.98 | 94.01 |
| B Transformer | PGD | 0.1 | 99.88 | 92.53 | 93.83 |
| B Transformer | PGD | 0.5 | 99.88 | 25.42 | 23.02 |
| B Transformer | PGD | 1.0 | 99.88 | **16.24** | 20.41 |
| B Transformer | DeepFool | – | 99.88 | 17.99 | 34.15 |
| C GNN | FGSM | 0.1 | 86.54 | 67.93 | |
| C GNN | PGD | 0.1 | 86.54 | **56.16** | |

The models alone fall about as far as AAD's NIDS does in 1b.

### 2b. The fused rungs, with all three views attacked at once (ABC) at eps 0.1

The table gives window recall %. Clean recall is:

| | recall % | worst fold % |
|---|---:|---:|
| rung 3 | 99.27 | 97.00 |
| rung 4 | 99.51 | 98.00 |
| rung 5 | 98.80 | 95.12 |

| attack | B reading | rung 3 | rung 4 | rung 4 worst | rung 5 | rung 5 worst | rung 4 "suspected evasion" % |
|---|---|---:|---:|---:|---:|---:|---:|
| FGSM | feature | 93.39 | 93.96 | 86.51 | 97.12 | 90.39 | 30.01 |
| BIM | feature | 91.59 | 91.83 | 84.57 | 95.79 | 90.39 | 29.62 |
| PGD | feature | 91.30 | 91.80 | 85.01 | 94.45 | 89.78 | 30.16 |
| FGSM | projected | 96.32 | 95.05 | 90.83 | 97.53 | 90.67 | 30.01 |
| BIM | projected | 96.42 | 95.82 | 90.79 | 98.24 | 94.74 | 29.62 |
| PGD | projected | 94.68 | 95.29 | 90.76 | 97.86 | 94.55 | 30.16 |
| DeepFool (A and B) | feature | 96.88 | 97.16 | 93.57 | 93.79 | 87.92 | 72.65 |

### 2c. A stronger attack on the Transformer (A and C held at eps 0.1)

| attack | B eps | B reading | rung 4 | rung 5 | ahead |
|---|---:|---|---:|---:|---|
| PGD | 0.1 | feature | 91.80 | 94.45 | rung 5 |
| PGD | 0.3 | feature | 81.94 | 77.12 | rung 4 |
| PGD | 0.5 | feature | 80.89 | 63.23 | rung 4 |
| PGD | 1.0 | feature | 81.59 | 66.24 | rung 4 |
| PGD | 1.0 | projected | 80.49 | **64.06** | rung 4 |
| BIM | 1.0 | projected | 83.81 | 67.06 | rung 4 |

### 2d. Per attack class, PGD on ABC at eps 0.1

| class | windows | rung 4 % | rung 5 % |
|---|---:|---:|---:|
| Recon | 3,288 | 98.09 | 97.93 |
| C2 | 690 | **58.74** | 76.38 |
| BruteForce | 304 | 100.00 | 100.00 |
| DDoS | 144 | 86.34 | 88.19 |
| ToolTransfer | 51 | 99.35 | 99.35 |

### 2e. Attacks evaded under feature-space ART

The count is the same as in part 3b: none of an attack's windows alerts, out of 31 attacks. Source: `scripts/31b_gotham_art_attacks_evaded.py`, `gotham_art_attacks_evaded.md`. Cells show the mean over 3 seeds' models, with the worst seed in brackets. A and C are always attacked at eps 0.1.

| attack (view B's eps and reading) | views attacked | rung 3 | rung 4 | rung 5 |
|---|---|---:|---:|---:|
| none (clean) | – | 0 (0) | 0 (0) | 0 (0) |
| FGSM, B 0.1 feature | ABC | 0 (0) | 0 (0) | 0.33 (1) |
| BIM, B 0.1 feature | ABC | 0 (0) | 0 (0) | 0.33 (1) |
| PGD, B 0.1 feature | ABC | 0.33 (1) | 0 (0) | 0.33 (1) |
| PGD, B 0.1 projected | ABC | 0 (0) | 0 (0) | 0 (0) |
| PGD, B 0.3 feature | ABC | 1.00 (3) | 0 (0) | 3.67 (4) |
| PGD, B 0.5 feature | ABC | 0.67 (2) | 0.67 (1) | 5.33 (7) |
| PGD, B 0.5 projected | ABC | 0.67 (2) | 0.33 (1) | 3.00 (6) |
| PGD, B 1.0 feature | ABC | 1.00 (3) | 0.67 (1) | **7.00 (8)** |
| PGD, B 1.0 projected | ABC | 1.00 (3) | 0.33 (1) | 6.67 (8) |
| PGD, B 1.0 projected | B only | 0.33 (1) | 0 (0) | 6.67 (8) |
| PGD, B 1.0 projected | A only, or C only | 0 (0) | 0 (0) | 0 (0) |
| BIM, B 1.0 projected | ABC | 1.00 (3) | 0.33 (1) | 6.00 (7) |
| FGSM, B 1.0 projected | ABC | 0.67 (2) | 0.33 (1) | 1.33 (2) |
| DeepFool (A and B) | AB | 0 (0) | 0 (0) | 0 (0) |

Under PGD at B eps 1.0 (projected, on ABC), these attacks get through rung 5 (each counted per seed whose model missed it):

| class | seed-misses (of 3 seeds) | attacks |
|---|---:|---|
| C2 | 9 | all three C2 attacks, every seed |
| ToolTransfer | 3 | |
| DDoS | 3 | |
| Recon | 3 | coap Recon in 2 seeds, mirai-infection Recon in 1 |
| BruteForce | 2 | |

Rung 4's only miss is coap-amplificator Recon, in one seed.

**The difference between rung 4 and rung 5:**
- **Rung 5 is driven by one view.** Rung 5's whole loss comes from the Transformer (view B): attacking only B evades as many attacks as attacking all three.
- **Rung 4 holds because one flagging view is enough.** That only fails if every view is fooled at once, which never happened for more than 1 of 31 attacks.

False alarms on benign test windows stay at clean levels:

| | clean % | under PGD on ABC % |
|---|---:|---:|
| rung 3 | 2.82 | 2.67 |
| rung 4 | 3.22 | 3.08 |
| rung 5 | 2.43 | 2.36 |

**Reading part 2.** No single view model has to be beaten; every window is scored by three different models.
- **The ladder holds up far better than one model.** One model falls to 16–56% (2a), but the fused rungs keep 91–98% of attack windows at eps 0.1.
- **Which rung wins depends on attack strength.** At eps 0.1 the learned rung 5 is better. Once the Transformer attack is stronger (eps 0.3 or more), the fixed conformal rung 4 leads by 5 to 18 points.
- **C2 is the weak class.**
- **These are not realizable.** ART's edits include fewer packets, reversed directions and resized victim replies, which no capture would show.

---

## 3. Gotham ladder against realizable packet-space attacks (script 33)

**How it was run.** The attacker's own packets were changed, then re-extracted with the same extractor and scored by the same saved models and clean-fitted rules. The settings were:

| action | settings | limit |
|---|---|---|
| pad | 0 / 64 / 256 / 1024 / max bytes | |
| slow | 1 / 2 / 5 / 10 / 20× | DDoS may lose at most half its rate |
| split | none, or 64 / 16 / 4 attacker packets per connection | TCP pays the handshake |

That is 17 settings × 4 folds × 3 seeds. The attacker is black box: it does not adapt to the models.

### 3a. Window recall and false alarms per setting

| pad | slow | split | rung 3 % | rung 3 worst | rung 4 % | rung 4 worst | rung 5 % | rung 5 worst | FPR r3 / r4 / r5 % | rung 4 "suspected evasion" % |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
| 0 | 1 | 0 (clean) | 99.27 | 97.00 | 99.51 | 98.00 | 98.80 | 95.12 | 2.82 / 3.22 / 2.43 | 4.15 |
| 64 | 1 | 0 | 99.46 | 97.78 | 99.55 | 98.84 | 98.81 | 95.12 | 2.82 / 3.22 / 2.43 | 4.82 |
| 256 | 1 | 0 | 99.55 | 98.18 | 99.61 | 99.09 | 98.82 | 95.12 | 2.82 / 3.22 / 2.43 | 13.45 |
| 1024 | 1 | 0 | 99.55 | 98.15 | 99.27 | 98.10 | 98.85 | 95.27 | 2.83 / 3.23 / 2.43 | 15.17 |
| max | 1 | 0 | 99.59 | 98.34 | 99.23 | 98.03 | 98.85 | 95.27 | 2.83 / 3.23 / 2.43 | 15.59 |
| 0 | 2 | 0 | 99.45 | 98.05 | 99.46 | 98.14 | 98.82 | 95.40 | 2.96 / 3.38 / 2.52 | 3.39 |
| 0 | 5 | 0 | 99.20 | 98.04 | 99.32 | 97.57 | 98.47 | 94.23 | 3.31 / 3.75 / 2.67 | 2.78 |
| 0 | 10 | 0 | 95.73 | 91.70 | 96.46 | 93.00 | **94.49** | 87.95 | 3.91 / 4.40 / 2.91 | 2.35 |
| 0 | 20 | 0 | 95.83 | 93.37 | 96.15 | 93.11 | 94.57 | **86.53** | 4.11 / 4.63 / 3.00 | 3.30 |
| 0 | 1 | 64 | 99.31 | 97.09 | 99.09 | 98.00 | 98.82 | 95.12 | 2.83 / 3.23 / 2.43 | 4.59 |
| 0 | 1 | 16 | 99.20 | 96.87 | 98.89 | 97.84 | 98.79 | 95.02 | 2.82 / 3.22 / 2.43 | 5.29 |
| 0 | 1 | 4 | 99.31 | 97.09 | 99.47 | 98.00 | 98.82 | 95.12 | 2.94 / 3.41 / 2.48 | 6.63 |
| 256 | 5 | 0 | 99.24 | 98.07 | 99.67 | 99.28 | 98.49 | 94.23 | 3.32 / 3.75 / 2.67 | 23.71 |
| 256 | 1 | 16 | 99.49 | 98.12 | 99.08 | 97.65 | 98.81 | 95.02 | 2.83 / 3.22 / 2.43 | 11.33 |
| 0 | 5 | 16 | 97.26 | 95.79 | 97.43 | 95.44 | 97.74 | 92.20 | 3.29 / 3.75 / 2.65 | 4.45 |
| 256 | 5 | 16 | 97.19 | 95.66 | 96.99 | 94.57 | 97.66 | 92.20 | 3.30 / 3.75 / 2.66 | 20.69 |
| max | 20 | 4 | 99.30 | 98.82 | 99.27 | 98.84 | 97.03 | 89.48 | 4.14 / 4.64 / 2.97 | 45.69 |

### 3b. Attacks evaded

There are 31 attacks, each counted by all 3 seeds' models.

| any of the 17 settings | rung 3 | rung 4 | rung 5 |
|---|---:|---:|---:|
| attacks evaded | **0 / 31** | **0 / 31** | **0 / 31** |

### 3c. Closest calls

This is the setting that left the fewest alerting windows, for the worst seed. "Own" windows are the attacker host's own; the rest are victims answering.

| fold | attack | rule | windows (own), clean | alerts (own), clean | fewest at | alerts (own) | fold's false alarms |
|---:|---|---|---|---|---|---|---:|
| 0 | merlin DDoS | rung 5 | 8 (4) | 8 (4) | pad max, slow 20, split 4 | 7 (2) | 310 |
| 0 | mirai-dos C2 | rung 5 | 69 (31) | 69 (31) | slow 20 | **8 (4)** | 310 |
| 0 | mirai-dos C2 | rung 4 | 69 (31) | 69 (31) | slow 20 | 11 (5) | 332 |
| 1 | mirai-dos C2 | rung 5 | 68 (30) | 68 (30) | slow 20 | 12 (6) | 271 |
| 2 | mirai-dos C2 | rung 5 | 70 (31) | 70 (31) | slow 20 | 12 (5) | 105 |

### 3d. What each action costs the attacker

The table is weighted by packets over attacks. "Rate lost" is the share of its sending rate the attacker gives up.

| setting | BruteForce | DDoS |
|---|---|---|
| pad 256 | +187% bytes | +55% bytes |
| pad max | +1,056% bytes | +222% bytes |
| slow 20 | −95% rate, 20× duration | −50% rate (floor), 2× duration |
| split 4 | 9.1× connections, +140% packets inserted | 1.09× connections |

*Correction made Nov 23:* earlier versions of this table showed DDoS bytes added of about 1.2e11% for settings without padding. That was a 32-bit overflow in cells built before the int64 fix, and those cells were missed by the first recompute. All 68 cells are now recomputed, and DDoS without padding is correctly 0%.

**Reading part 3.** The attacker changes real packets, but not adaptively.
- **No attack evades.** Every one of the 31 attacks is still caught by every rung, in every setting.
- **Slowing is the only action that bites.** At 10–20× slower, window recall drops about 3–5 points pooled and up to 12 points on the worst fold for rung 5. But it spreads the attack over more windows rather than silencing it, and it costs up to 95% of the attacker's rate.
- **Padding blinds view A but nothing else.** It pushes rung 4's "suspected evasion" share up, from 4% to 46%, because view C still flags while view A goes quiet. That is exactly the case that outcome exists to catch.
- **The nearest miss is mirai-dos C2.** Its alerting windows fall from about 69 to 8–13 at 20× slower.

---

## 4. Gotham ladder against the ART attacks of part 2, realized as packets (tier 1, script 34)

*Added Nov 25, 2026. Source: `gotham_art_realized.md`. 112 cells in all: every attack of part 2 at seed 42, plus PGD at seeds 7 and 2026, each on 4 folds.*

Each ART edit of part 2 is read as a demand on the attacker's own packets:
- padding;
- a slower send schedule;
- PSH on data segments;
- connection churn;
- for floods, forged source addresses.

Demands no attacker can meet are counted, not approximated. The changed packets are then re-extracted and scored by the same models and rules. Every ART edit is used, whether or not it fooled the model in feature space.

Pooled window recall, feature space (part 2) against realized:

| view attacked | attack | eps | ART edits realizable | rung 3 feature → realized | rung 4 feature → realized | rung 5 feature → realized | attacks evaded (any rung) |
|---|---|---|---:|---|---|---|---|
| A | PGD | 0.1 | 8.8% | 99.23 → 94.78 | 99.49 → 96.37 | 98.70 → **92.62** | 0 of 93 |
| A | FGSM | 0.1 | 10.3% | 99.29 → 96.58 | 99.20 → 96.38 | 98.79 → 95.00 | 0 of 31 |
| B | PGD | 1.0 | 11.2% | 93.06 → 99.27 | 96.79 → 99.36 | 76.09 → 98.79 | 0 of 93 |
| C | PGD | 0.1 | 11.8% | 98.88 → 98.87 | 98.59 → 98.77 | 98.66 → 98.15 | 0 of 93 |
| ABC | PGD | 0.1 | 10.0% | 94.68 → 95.45 | 95.29 → 96.97 | 97.86 → 93.84 | 0 of 93 |
| ABC | PGD | 1.0 | 8.9% | 75.53 → 95.43 | 80.49 → 96.97 | 64.06 → 93.84 | 0 of 93 |

The worst single fold is fold 0, seed 2026, view A PGD:
- rung 3 75.4%;
- rung 5 70.4%.

Rung 4's worst fold is 86.3% (fold 2, seed 2026, ABC PGD).

**Reading part 4.**
- **No attack evades, in any of the 112 cells, at any rung.**
- **Only about 9–12% of ART's edits can be sent** (up to 64% for view B at eps 0.1, where most edits are size bins). The rest are things a sender can't do: fewer packets, reversed direction, changes to victims' replies, or lowered flag counts.
- **Transformer and joint ART lose most of their effect once realized.** Feature-space ART on B at eps 1.0 took rung 5 to 76%. Realized, rung 5 is back at about 99%, and ABC goes from 64% to 94%.
- **View A edits do more realized than in feature space.** They carry over to the other views, since padding and slowing change what B and C see too, which ART never modelled. This is the strongest packet-space result so far: rung 5 at 92.6% pooled, and 70.4% on its worst fold. That is below the black-box sweep's 94.5% and 86.5%, but every attack still has alerting windows.

---

## Summary across the four

Each row is the worst figure reported in that part. "Detection" is the per-row detection rate (part 1) or window recall (parts 2 and 3).

| system | attack | strongest result for the attacker | defender keeps |
|---|---|---|---|
| AAD NIDS alone (CICIoT2023) | ART PGD, eps 0.1 | CNN: 99.76% evasion | **0.22%** detection |
| AAD NIDS + validator | ART, all 12 cells | 0.04% pass-and-evade (FGSM × MLP) | 99.96%. The validator also rejects 39.9% of clean attacks and 1.0% of benign rows |
| AAD, realizable (M4) | white-box `feat_pgd_ens`, spec C | 38.95% pass-and-evade | 61.05% |
| Gotham, one view model alone | ART PGD (B at eps 1.0) | Transformer: 16.24% detection | 16.24% |
| Gotham rung 4, three views fused | ART PGD on ABC, B eps 1.0 projected | 80.49% window recall; 1 of 31 attacks evaded (worst seed) | 80.49% |
| Gotham rung 5, three views fused | ART PGD on ABC, B eps 1.0 projected | 64.06% window recall; 8 of 31 attacks evaded (worst seed) | 64.06% |
| Gotham rungs 3/4/5, realizable black box | 17 packet settings | 94.49% recall pooled, 86.53% worst fold; 0 of 31 attacks evaded | ≥ 94.5% |
| Gotham rungs 3/4/5, ART realized as packets (tier 1) | ART PGD on view A, eps 0.1 | rung 5 92.62% pooled, 70.38% worst fold; 0 of 31 attacks evaded in all 112 cells | ≥ 92.6% |

**What this shows.**
1. **Unrealizable ART collapses a single model on both datasets.** It gets AAD's CNN to 0.22% and Gotham's Transformer to 16.24%.
2. **AAD defends with a gate that rejects unrealistic inputs.** It stops ART completely, but some of that is because ART's rows are unrealistic, and the gate also rejects 40% of clean attacks.
3. **The Gotham ladder defends by redundancy across views.** Fused, it still detects 64–98% of attack windows even under feature-space ART on all views, with no change in false alarms.
   - **At eps 0.1:** at most 1 of 31 attacks gets through any rung.
   - **At view B eps 1.0:** rung 5 lets up to 8 of 31 through; rung 4 at most 1.
4. **Restricted to what an attacker can actually send, nothing evades the Gotham ladder.** The black-box packet-space attacker lowers window recall by at most about 5 points pooled.

**Not yet covered.** Parts 3 and 4 are not adaptive: the sweep is black-box, and tier 1 follows ART edits computed without the packet constraints. AAD's M4 shows adaptive white-box attackers do much better, so tier 2 attacks the packets directly:

| tier | what it is | status |
|---|---|---|
| 1 | the ART edits of part 2 turned into packet changes, including source spoofing for DDoS | done: part 4 |
| 2 | PGD directly on the packet changes, against rung 4's and rung 5's decisions (script 35) | gates pass; pilot (mirai-dos C2, fold 0) not evaded: best 8 alerting windows at every rung, by slowing 20×; full run not started (`gotham_pkt_pgd.md`) |
