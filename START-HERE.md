# ACRE: where the work stands and where to pick it up

This folder is a handover snapshot of ACRE as of Nov 19, 2026. ACRE evaluates and extends AAD
(Verma et al., IEEE TCE 71(4), 2025), an adversarial-attack detector for IoT intrusion detection,
first on CICIoT2023 (milestones M0 to M4) and now as a multi-view detector on the Gotham 2025
dataset (the five-rung ladder). Read this page first. It says what is here, what to read in which
order, and what to do next.

All paths below are relative to this folder. Commands for the CICIoT2023 work run from `aad/`, and
commands for the Gotham work from `acre/`.

**Dec 2, 2026: the work is now in two folders.** `aad/` holds the AAD work on CICIoT2023 (M0 to M4)
and the archived IDS2018 reproduction. `acre/` holds the Gotham work: the detector ladder with
LightGBM, the Transformer and the GNN, and every attack on it (scripts `10` to `37`, package
`src/acre/`). Neither folder imports the other: `acre/` has its own copies of the few AAD helpers it
used (metrics, model helpers, the ART wrappers). The sections below are the Nov 19 snapshot with
its paths updated to the new folders.

---

## 1. Set up

| Step | Command |
| --- | --- |
| Python | 3.10.11 (the versions in `requirements.txt` are pinned to it) |
| Environment | `python -m venv .venv`, then `.venv\Scripts\python.exe -m pip install -r requirements.txt` |
| PCAP reader, only to re-extract Gotham | `.venv\Scripts\python.exe -m pip install dpkt==1.9.8` |
| Run a script | from `aad/` or `acre/`: `..\.venv\Scripts\python.exe scripts\<name>.py` |

Everything here was run on a CPU-only Windows 11 machine (6 cores, 16 GB RAM). The longest single
job is the Transformer on view B, about 3.7 hours with one process per seed.

---

## 2. What is in this folder

| Path | What it holds |
| --- | --- |
| `START-HERE.md` | this page |
| `README.md` | the repository overview |
| `.venv/`, `requirements.txt` | the shared Python environment |
| **`aad/`** | **the AAD work on CICIoT2023 (M0 to M4) and the IDS2018 archive** |
| `aad/README.md` | setup, data, and milestone status for M0 to M4 |
| `aad/docs/` | the CICIoT2023 milestone docs and the original reproduction's walkthroughs |
| `aad/src/aad/` | data pipeline, baseline models (MLP, CNN, LSTM, EIDS), validator, discriminator, ART attacks, the M4 realizable attacker |
| `aad/scripts/` | `01` to `07`: the CICIoT2023 milestones |
| `aad/config/`, `aad/tests/` | their settings and unit tests |
| `aad/archive/cicids2018/` | the archived CSE-CIC-IDS2018 reproduction of AAD (reports and configs) |
| `aad/artifacts/reports/` | the CICIoT2023 result tables and logs |
| **`acre/`** | **the Gotham work: the five-rung ladder with LightGBM, Transformer and GNN views, and the attacks on it** |
| `acre/README.md`, `acre/REPLICATE.md` | what is there, and how to rerun each result |
| `acre/docs/` | the Gotham progress record, walkthrough, implementation plan, and the realizable-evasion plan |
| `acre/src/acre/` | extractor, ART attack helpers for the three views, the packet-space attacks (`attacks/realizable/`), and copies of the AAD metrics and model helpers |
| `acre/scripts/` | `10` to `37`, in run order, and `diag/` |
| `acre/config/`, `acre/tests/` | Gotham settings (`attacks_gotham.yaml`, `realism_gotham.yaml`, plus copies of `models.yaml` and `attacks.yaml`) and unit tests |
| `acre/artifacts/reports/` | every Gotham result table, per-run JSON, and run log (`gotham_*`) |
| `acre/artifacts/models/gotham_*` | saved per-fold, per-seed view outputs; in `gotham_views_firstplan/`, also the trained LightGBM models and the Transformer and GNN weights |
| `acre/artifacts/adversarial_gotham*/` | the attacks' saved outputs: ART scores, packet sweeps, tier 1 and tier 2 edits |
| `acre/data/processed/gotham/` | the extracted Gotham data: flow tables, sequences, causal snapshots, host windows, the causal flow rows used for training (`flowviews_causal/`), the window table, and view C's graph |

**Not included**, and how to get each:

| Left out | Why | To get it |
| --- | --- | --- |
| Raw Gotham captures (23.8 GB) | public, and every derived table is included | Zenodo record 14502760, then `acre/REPLICATE.md` |
| `acre/data/processed/gotham/flowviews/` (1.8 GB) | the non-causal flow rows, superseded by `flowviews_causal/` | `acre/scripts/25_gotham_rung3_flows.py --stage prep` |
| CICIoT2023 data, trained models, and adversarial sets | decided for this handover: code and docs only | the 13.75 GB merged CSV, then `aad/scripts/01_prepare.py` onward (`aad/README.md`, "Setup") |
| The base paper, the proposal, CIC's supplementary material | not ours to redistribute | from the project owner |
| Git history | this is a working-tree snapshot, not a repository | see section 6 |

---

## 3. What to read, in order

| Order | File | Read it for |
| --- | --- | --- |
| 1 | [`acre/docs/gotham-progress.md`](acre/docs/gotham-progress.md) | the short record from dataset selection to now: one screen of status, then each rung's result, the open issues, and what comes next |
| 2 | [`acre/docs/gotham-walkthrough.md`](acre/docs/gotham-walkthrough.md) | the guided path for meetings: every step with its code (file, function, line), command, result file, and the number to show; §17 indexes every result file |
| 3 | [`acre/docs/gotham-implementation-plan.md`](acre/docs/gotham-implementation-plan.md) | the full plan and reasoning; §5 the ladder, §10 every result table (§10.8 rung 5, §10.9 the first plan's models) |
| 4 | [`acre/REPLICATE.md`](acre/REPLICATE.md) | rerunning any Gotham result |
| 5 | [`aad/docs/m4-realizable-attacks.md`](aad/docs/m4-realizable-attacks.md) and [`aad/docs/m4-technical-reference.md`](aad/docs/m4-technical-reference.md) | the realizable attacker built on CICIoT2023, which is the next thing to port to Gotham |
| 6 | [`aad/docs/m1-data-pipeline.md`](aad/docs/m1-data-pipeline.md), [`m2-baselines.md`](aad/docs/m2-baselines.md), [`m3-validator.md`](aad/docs/m3-validator.md), [`m4-plan.md`](aad/docs/m4-plan.md) | the CICIoT2023 milestones M1 to M4 |
| 7 | [`aad/docs/phases-1-4-walkthrough.md`](aad/docs/phases-1-4-walkthrough.md), [`phase03-04-explained.md`](aad/docs/phase03-04-explained.md) | the original AAD reproduction, phases 1 to 4 |
| 8 | [`aad/docs/ciciot2023-features.md`](aad/docs/ciciot2023-features.md), [`ciciot2023-label-quality.md`](aad/docs/ciciot2023-label-quality.md), [`ciciot2023-implementation-plan.md`](aad/docs/ciciot2023-implementation-plan.md), [`novel-iot-attacks-catalog.md`](aad/docs/novel-iot-attacks-catalog.md) | background on CICIoT2023 and on candidate IoT attacks |

---

## 4. Where the work stands

The Gotham ladder moves one variable per rung, at a 1% false-alarm budget, on 4 folds that hold
devices out, with 3 seeds. Balanced accuracy, pooled over the folds:

| Rung | What it is | Result |
| --- | --- | --- |
| 1 | AAD as published: MLP, CNN, LSTM on one vector, OR fusion | 98.49% once the training schedule fits the data |
| 2 | the same networks, a learned fusion rule | ties rung 1 |
| 3 | three views split by attacker cost (A flow statistics, B packet sequence, C host behavior), learned fusion, causal | 99.65% |
| 4 | the same views, conformal p-values, fixed rule with 3 outcomes (pass, alert, suspected evasion) | 99.49%, false alarms 0.38%, and a faked view A is labeled 'suspected evasion' about 90% of the time |
| 5 | a learned rule over the p-values, trained on clean plus faked-view windows | 98.91%; on faked-view patterns it never trained on, recall falls to 48% to 65% where rung 4 holds 86% to 98% |

Then the first plan's own view models replaced the stand-ins (LightGBM on A, a Transformer on B, a
graph neural network on C). They score lower: rung 4 falls to 98.14%, and the GNN breaks the 1%
budget (3.22%) because it learned how many capture points saw a host. Rung 4 still holds the
held-out evasion patterns far better than rung 5. Details: progress §10, walkthrough §15, plan §10.9.

The robustness figures above come from a substitution probe (one view's input replaced with a
benign window's). On Nov 19 rungs 4 and 5 were also run against ART adversarial examples (FGSM,
BIM, PGD, DeepFool) on the first plan's view models. These are feature-space, not realizable. At
eps 0.1 on every view, rung 4 keeps 91.8% of attack windows and rung 5 94.5%: weak attacks do not
break rung 5 as the probe suggested. With view B pushed harder (eps 0.5), rung 4 keeps 80.9% and
rung 5 63.2%. Attacks on view A put 44% of attack windows in rung 4's 'suspected evasion'. Details:
progress §11, walkthrough §16, plan §10.10.

---

## 5. Where to pick up

### 5.1 Done Nov 19: ART attacks on rungs 4 and 5

**Status, Nov 19, 2026: done, attack only, feature-space.** The three decisions below were settled
as:
1. nothing adversarially trained;
2. LightGBM attacked by transfer from an MLP surrogate;
3. rung 5's held-out split kept, with A and C trained and B, AB, AC, BC, ABC held out.

The code:
- `acre/src/acre/attacks/gotham.py` holds the helpers for the three views, and `wrap()` now takes an
  `input_shape`.
- `acre/scripts/30_gotham_art_views.py` runs the attacks per view.
- `acre/scripts/31_gotham_art_rung45.py` scores rungs 3 to 5 on every attacked-view pattern, after
  checking that the clean results reproduce exactly.
- The settings are in `acre/config/attacks_gotham.yaml`, and the tests in
  `acre/tests/test_attacks_gotham.py`.

The results are in `acre/artifacts/reports/gotham_art_rung45.md` and walkthrough §16. Not done:
- adversarial training;
- attacks adaptive to the fusion rule;
- attacks on the stand-in models.

The original brief follows, for the record.

**Asked for by the project owner on Nov 17, 2026:** train and test rungs 4 and 5
against adversarial attacks made with ART (the Adversarial Robustness Toolbox, pinned at 1.17.1),
with realistic attackers to follow later. The model change of section 4 was done first.

What already exists:
- [`aad/src/aad/attacks/wrappers.py`](aad/src/aad/attacks/wrappers.py) wraps a Keras model with a
  2-unit softmax as an ART classifier, and [`generate.py`](aad/src/aad/attacks/generate.py) runs
  FGSM, BIM, PGD, and DeepFool with the settings in [`config/attacks.yaml`](aad/config/attacks.yaml).
  Both were written for CICIoT2023's flat `(n_features,)` input and check for it, so the Transformer
  (input `(32, 9)`) and the GNN (whole-graph input) need their own wrappers.
- The trained models of the first plan are in `acre/artifacts/models/gotham_views_firstplan/`:
  `fold<f>_seed<s>_a_lgbm.txt` (load with `lightgbm.Booster(model_file=...)`), and
  `_b_transformer.weights.h5` and `_c_gnn.weights.h5` (rebuild with `build_transformer()` or
  `build_gnn()` from `scripts/29_gotham_views_firstplan.py`, call the GNN once on its inputs to
  build it, then `load_weights`). The stand-in models were never saved, only their outputs; to
  attack them, rerun `scripts/26_gotham_rung3_causal.py --stage views` with a line added to save
  each model.
- The inputs: view A's causal flow rows are `acre/data/processed/gotham/flowviews_causal/XA.npy`
  (21 statistics plus 4 protocol flags per row; `pair_row` and `pair_win` map rows to windows),
  view B's tokens are `seq_tok.npy` with `row_seq` and `row_cut`, encoded by `encode_cut` in
  `scripts/26`, and view C is the window table `windows_rung1.parquet` with the graph
  `graph_firstplan.npz`.

Decisions to settle with the project owner before building it (raised on Nov 17 but not yet
answered):
1. **What is adversarially trained**: the view models (as AAD's phase 6 does), rung 5's rule only,
   or nothing (attack only). Rung 4's rule has nothing to train.
2. **How the tree models are attacked**: gradient attacks need a differentiable model. LightGBM and
   scikit-learn trees can be attacked by transfer from the networks, or by ART's query-only
   attacks (for example HopSkipJump) on a sample.
3. **Which attacked-view patterns are held out** of any training, to keep the test honest as rung 5
   did (trained on A or C alone, held out B and every two-view pattern).

Two things to handle in the design, whatever is decided:
- **The decision is per window, the attack is per flow.** An attack window holds a median of 1
  flow, but DDoS windows hold up to 828,860, and an evasion has to move every flow the window's
  verdict depends on (the maximum or the mean, as rung 4 reads it).
- **View B is discrete.** Its 32 tokens are direction, a size bin, and TCP flags; a gradient step
  on the encoded input produces values no packet has, so results must be projected back to valid
  tokens or labeled as feature-space only. The same caution as the M4 docs on feature-space attacks
  applies throughout.

### 5.2 Next task: realizable attacks and the cost of evasion

Port the M4 realizable attacker (`aad/src/aad/attacks/realizable/`, `aad/scripts/03b` to `03d`,
`aad/config/realism.yaml`, documented in the M4 docs of section 3) to Gotham, where packets are
available, so a perturbation can be applied to a flow and the features recomputed by the extractor
(`acre/src/acre/extract/gotham.py`). This is what settles rung 4 against rung 5 with real attacks (the feature-space ART run found the
answer depends on attack strength: rung 5 is ahead under weak attacks, rung 4 under strong ones), and
it unblocks the cost-of-evasion metric of plan §5. BruteForce is the class the progress document
suggests leading with.

### 5.3 Decisions waiting on the project owner

| Decision | Evidence so far | Where |
| --- | --- | --- |
| Make rung 4's fixed rule the design's fusion, against the Nov 11 choice of a learned rule | rung 5 does not beat rung 4 with either set of view models | progress §9 and §10, plan §10.8 and §10.9 |
| Which view models the design keeps | the first plan's models score below the stand-ins, untuned | progress §10, plan §10.9 |
| Whether to rebuild the GNN's graph so training graphs are as sparse as test graphs | without cross-capture edges the GNN's false alarms fall from 4.0% to 1.1% | walkthrough §15 |
| Committing the Gotham work | nothing is committed; see section 6 | |

### 5.4 Later

The other two datasets chosen for the project, IoT-23 and CICIoT2023, through the same extractor;
it is also the only way to test an attacker the models have not seen (progress §12, plan §7). The
full list of open issues is in progress §11.

---

## 6. Repository and history

The code lives in the GitHub repository `Ayan-Subhan/ACRE`. This snapshot was taken on the local
branch `gotham-multiview`, which was cut from `m4-realizable` at commit `3aaf80f`. That commit is
one ahead of `origin/m4-realizable` and was not pushed. Every Gotham file (scripts `10` to `29`,
the extractor, the Gotham docs, and the results) is uncommitted, as are small edits to
`aad/README.md`, `aad/src/aad/attacks/wrappers.py` (a docstring), and `requirements.txt`
(LightGBM 4.3.0 added). To continue in git, check out `3aaf80f` on a branch and copy this folder
over it; `.gitignore` already keeps the data and model folders out of version control.

---

## 7. Conventions to keep

- **Keep the walkthrough current.** Whenever a Gotham script or result changes, update the section
  of `acre/docs/gotham-walkthrough.md` that cites it, recheck its line links (they move when code is
  edited), and add a row to its change log. Keep `gotham-progress.md` and plan §10 in step with it.
- **One variable per rung,** the same folds, seeds, rows, and 1% budget, and every new model family
  compared against the earlier ones on identical windows. Each new script so far has reproduced the
  earlier families' stored results exactly before adding anything; keep doing that check.
- **Report the honest denominators**: pooled and worst-fold figures, the achieved false-alarm rate
  against the budget, and whether a robustness figure is a probe, a feature-space attack, or a
  realizable one.
- **The project is IoT intrusion detection**, not medical IoT, and sources cited in the write-up
  are journal papers whose details have been checked.
