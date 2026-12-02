# Replicating the Gotham work from this bundle

Start with [`docs/gotham-walkthrough.md`](docs/gotham-walkthrough.md). It walks through every step
with the code, the command, and the result file. This note says what the bundle holds and what can
be rerun from it.

## What is here

| Path | Content |
| --- | --- |
| `docs/gotham-walkthrough.md` | the walkthrough, with a result file index in §16 |
| `docs/gotham-progress.md` | the short progress record |
| `docs/gotham-implementation-plan.md` | the full plan and every result table (§10) |
| `src/aad/`, `config/`, `scripts/10` to `scripts/29` | all code |
| `artifacts/reports/gotham_*` | every result table, per-run JSON, and log |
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
rebuilds the one-file-per-run outputs that rungs 4 and 5 read.

## Not included

The base paper and the project proposal (not ours to redistribute), the CICIoT2023 milestones M0
to M4 (a separate body of work, in the repository), and the trained models of every earlier rung (those
scripts save model outputs, not models). Only `scripts/29` saves its trained models.
