# Replicating the Gotham work from this bundle

Start with [`docs/gotham-walkthrough.md`](docs/gotham-walkthrough.md). It walks through every step
with the code, the command, and the result file. This note says what the bundle holds and what can
be rerun from it.

## What is here

| Path | Content |
| --- | --- |
| `docs/gotham-walkthrough.md` | the walkthrough, with a result file index in §17 |
| `docs/gotham-progress.md` | the short progress record |
| `docs/gotham-implementation-plan.md` | the full plan and every result table (§10) |
| `src/aad/`, `config/`, `scripts/10` to `scripts/37`, `scripts/diag/` | all code |
| `artifacts/reports/gotham_*` | every result table, per-run JSON, and log |
| `artifacts/adversarial_gotham/` | the ART attacks' adversarial window scores, one file per run, view, attack, and eps (240 files, 9 MB) |
| `artifacts/models/gotham_*` | saved model outputs per fold and seed; in `gotham_views_firstplan/`, one file per run with every view output, and the first plan's trained models (LightGBM text files, Transformer and GNN weights) |
| `data/processed/gotham/` | the small extracted tables: `extract_summary.csv`, `hosts/`, `windows_rung1.parquet`, `windows_rung1_features.json`, and `graph_firstplan.npz` (view C's graph) |
| `requirements.txt` | the pinned environment |

## Environment

Python 3.10, then `pip install -r requirements.txt` (which includes LightGBM 4.3.0) and `pip install dpkt` (the PCAP reader, needed
only for extraction). Run every command from this folder.

## What runs with no dataset download

These read only the files in this bundle.

| Command | Reproduces | Time |
| --- | --- | --- |
| `python scripts/13_gotham_cross_device_calibration.py` through `scripts/19_...py` | the analyses of walkthrough §5 | under a minute each |
| `python scripts/23_gotham_rung2.py --tag sched` | rung 2 from saved rung 1 outputs | 1 min |
| `python scripts/23_gotham_rung2.py --tag sched --meta-source nested` | rung 2, nested stacking | 1 min |
| `python scripts/24_gotham_rung3.py --family hgb` | rung 3, window-level, trees | about 5 min |
| `python scripts/24_gotham_rung3.py --family mlp` | rung 3, window-level, MLP | about 2 h |
| `python scripts/22_gotham_rung1.py --batch-size 64 --max-epochs 200 --patience 15 --tag sched` | rung 1 from scratch | about 3 h |
| `python scripts/25_gotham_rung3_flows.py --stage fuse` | rung 3 per-flow, from saved view outputs | 1 min |
| `python scripts/26_gotham_rung3_causal.py --stage fuse` | rung 3 causal, from saved view outputs | 1 min |
| `python scripts/29_gotham_views_firstplan.py --stage rung3` | each view model alone, and rung 3 on the first plan's models | 1 min |
| `python scripts/29_gotham_views_firstplan.py --stage views --views c` | retrains the GNN on view C from the graph and window table (add `--drop-relations same` and so on for the ablations) | about 1.5 h |
| `python scripts/27_gotham_rung4.py` | rung 4, every model family | 2 min |
| `python scripts/28_gotham_rung5.py` | rung 5, every model family | 3 min |
| `python scripts/31_gotham_art_rung45.py` | rungs 3 to 5 under the ART attacks, from the saved adversarial scores; checks first that the clean results reproduce | 1.5 min |
| `python scripts/30_gotham_art_views.py --stage c --force` | regenerates the attacks on view C's GNN | about 5 min |

## What needs the dataset

The flow tables, sequences, and snapshots are 325 MB and the raw captures 25 GB, so they are not in
the bundle. To rebuild them, download the Gotham Dataset 2025 (Zenodo record 14502760, 23.8 GB),
unzip it, and run:

```
python scripts/11_extract_gotham.py --root <unzipped dataset> --out data/processed/gotham --workers 5
python scripts/12_verify_gotham_extract.py --out data/processed/gotham
python scripts/20_gotham_precheck.py --root <unzipped dataset>
python scripts/21_gotham_prepare_windows.py
```

Extraction takes about 8 minutes on 5 workers. After it, the `prep` and `views` stages of
`scripts/25` and `scripts/26` can be rerun as well, and so can `scripts/29 --stage graph` and
`--stage views --views a b` (LightGBM in 2 minutes, the Transformer in about 3.7 hours with one
process per seed). Rerunning a view writes per-view parts; `scripts/29 --stage merge` then
rebuilds the one-file-per-run outputs that rungs 4 and 5 read. The ART attacks on views A and B
read the same flow tables: `scripts/30_gotham_art_views.py --stage surrogate`, then `--stage a`
(about 20 min, then 80 min), and `--stage b` (about 25 min); add `--force` to overwrite the saved
files in `artifacts/adversarial_gotham/`.

## Checking the attacks on the ladder (scripts 30 to 37)

Run from this folder with the project environment (`..\.venv\Scripts\python.exe` on the
development machine). A **check** rebuilds a report from results saved in `artifacts/`; a
**rerun** repeats the attack. The packet-space attacks (sections 2 to 5 below) read per-capture packet
tables built by `scripts/32_gotham_packets.py --stage cache --zip <GothamDataset2025.zip>`
(`E:/gotham/packets` by default). Run one heavy command at a time: each loads the whole detector.
`--force` overwrites saved results.

First, the tests of the packet-edit rules and of the extractor copy (a few minutes):

```
python -m pytest tests/test_realizable_gotham.py tests/test_gotham_twin.py tests/test_attacks_gotham.py -q
```

| Attack | Command | What it does | Time | Output |
| --- | --- | --- | --- | --- |
| 1. ART, feature space | `python scripts/31_gotham_art_rung45.py` | check: rungs 3 to 5 from the saved adversarial scores | 1.5 min | `gotham_art_rung45.md` |
| | `python scripts/30_gotham_art_views.py --stage c --force` | rerun: the attacks on the GNN | 5 min | `artifacts/adversarial_gotham/` |
| 2. Black-box packet sweep | `python scripts/33_gotham_realizable.py --stage report` | check | 1 min | `gotham_realizable.md` |
| | `python scripts/33_gotham_realizable.py --stage sweep --folds 0 --seeds 42 --configs 0 8 --force` | rerun two settings: 0 is no change (must reproduce the clean results), 8 is 20x slower (the nearest miss); the grid is in `config/realism_gotham.yaml` | 3 min per setting | `artifacts/adversarial_gotham_real/` |
| 3. Tier 1, ART realized as packets | `python scripts/34_gotham_art_realized.py --stage report` | check | 1 min | `gotham_art_realized.md` |
| | `python scripts/34_gotham_art_realized.py --stage realize --folds 0 --seeds 42 --pgd-only --force` | rerun a slice: PGD, fold 0 | about 2 min per run | `artifacts/adversarial_gotham_art_real/` |
| 4. Tier 2, white-box packet attack | `python scripts/35_gotham_pkt_pgd.py --stage report` | check (version 2) | 1 min | `gotham_pkt_pgd_v2.md` |
| | `python scripts/35_gotham_pkt_pgd.py --stage gate --fold 0 --seed 42 --scenario mirai-dos --cls C2` | the exactness gate: the differentiable copy equals the real extractor and detector | a few min | printed |
| 5. Verified evasion (plan steps 1 to 5) | `python scripts/36_gotham_b_trace.py --run fold0_seed42_mirai-dos_C2_split0_rung5_sweep` | traces the Transformer's alerting windows to flows and tokens | a few min | `gotham_b_trace_*.md` |
| | `python scripts/diag/b_exhaustive.py` | every allowed padding of the C2 connection, on the real Transformer: best score 0.81 | a few min | printed |
| | `python scripts/diag/b_ack_cover.py` | the connection rebuilt without bare ACKs (still 1.0), and the cover share needed | a few min | printed |
| | `python scripts/diag/gnn_diag.py 20` | why the GNN flags its last windows at 20 cover exchanges a minute (neighbours, features, edges) | 3 min | printed |
| | `python scripts/37_gotham_cover.py --run fold0_seed42_mirai-dos_C2_split0_rung5_sweep --hold 0 1 --per-minute 0 20` | the fold 0 result: holding C2 during floods plus cover gives rung 4 = 0 | 6 min | `gotham_cover_*_0_20_hold.md` |
| | `python scripts/37_gotham_cover.py --run fold1_seed42_mirai-dos_C2_split0_rung4_sweep --hold 1 --per-minute 0 20` | fold 1 (29, then 178: the cover trips the GNN) | 7 min | `gotham_cover_fold1_*.md` |
| | `python scripts/37_gotham_cover.py --run fold2_seed42_mirai-dos_C2_split0_rung4_sweep --hold 1 --per-minute 0 20` | fold 2 (11, then 53) | 6 min | `gotham_cover_fold2_*.md` |
| 6. Shaped cover (long-lived flows) | `python scripts/37_gotham_cover.py --run fold0_seed42_merlin_C2_split0_rung4_zero --class-name "Merlin C&C Communication" --per-minute 0 40 60 --hold 0 1 --shape persist --services dns+ntp` | the merlin C2 fold 0 result: hold plus 40 long-lived DNS/NTP flows gives rung 4 = 0 of 142 | 5 min | `gotham_cover_fold0_seed42_merlin_C2_split0_rung4_zero_*persist*.md` |
| | `python scripts/37_gotham_cover.py --run fold0_seed42_merlin_C2_split16_rung4_sweep --class-name "Merlin C&C Communication" --per-minute 0 20 40 --shape even random persist --services dns+ntp` | even vs random vs long-lived cover on the same edit (136, 137, 10) | 5 min | `gotham_cover_*_even-random-persist_dns-ntp.md` |
| | `python scripts/37_gotham_cover.py --run fold1_seed42_mirai-dos_C2_split0_rung4_sweep --per-minute 0 4 8 12 --hold 1 --shape persist --services dns+ntp --span c2` | mirai-dos fold 1: even 4 flows a minute wake the GNN (29, then 247) | 30 min | `gotham_cover_fold1_*persist*span-c2.md` |
| | `python scripts/diag/gnn_cover_diag.py --run fold1_seed42_mirai-dos_C2_split0_rung4_sweep --per-minute 20 --hold 1 --services usual --span c2` | why the GNN still flags windows under cover (features, neighbours, edges cut) | 8 min | printed |

A full tier 2 search (`--stage pgd`) takes hours per attack and, with `--force`, overwrites the saved
best edits (`artifacts/adversarial_gotham_pkt_pgd_v2/*_x.npz`) that scripts 36 and 37 start from.
The results and their reading are in `docs/realizable-evasion-plan.md` §1a.

## Not included

The base paper and the project proposal (not ours to redistribute), the CICIoT2023 milestones M0
to M4 (a separate body of work, in the repository), and the trained models of every earlier rung (those
scripts save model outputs, not models). Only `scripts/29` saves its trained models.
