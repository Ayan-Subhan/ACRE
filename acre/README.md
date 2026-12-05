# ACRE on Gotham 2025: the multi-view detector ladder and the attacks on it

This folder holds the Gotham work, separated from the AAD work on CICIoT2023 (`../aad/`) on Dec 2,
2026. Neither folder imports the other; they share only the Python environment in `../.venv`.

## What is here

| Path | Content |
| --- | --- |
| `docs/gotham-progress.md` | the short progress record |
| `docs/gotham-walkthrough.md` | every step with its code, command and result file (§17 indexes the result files) |
| `docs/gotham-implementation-plan.md` | the full plan and every result table (§10) |
| `docs/realizable-evasion-plan.md` | the packet-space attacks and what they found (§1a) |
| `REPLICATE.md` | how to rerun or check each result, and how long each takes |
| `src/acre/extract/` | the PCAP extractor for the three views |
| `src/acre/attacks/` | the ART attack helpers for the three views (`gotham.py`, `generate.py`, `wrappers.py`) and the packet-space attacks (`realizable/`) |
| `src/acre/evaluate.py`, `src/acre/models/` | metrics and model helpers, copied from `../aad/src/aad/` |
| `scripts/10` to `scripts/37`, `scripts/diag/` | the work in run order (see below) |
| `config/` | `attacks_gotham.yaml`, `realism_gotham.yaml`, and copies of `models.yaml` and `attacks.yaml` |
| `tests/` | unit tests on synthetic inputs, no dataset needed |
| `artifacts/reports/gotham_*` | every result table, per-run JSON and log |
| `artifacts/models/gotham_*` | saved model outputs per fold and seed, and the trained LightGBM, Transformer and GNN in `gotham_views_firstplan/` |
| `artifacts/adversarial_gotham*/` | the attacks' saved outputs |
| `data/processed/gotham/` | the extracted Gotham data |

## The scripts

| Scripts | Stage |
| --- | --- |
| `10` to `21` | dataset checks, extraction, the window table |
| `22` to `28` | the five-rung ladder (rung 1 AAD as published, rung 3 three views, rung 4 conformal fusion, rung 5 learned fusion) |
| `29` | the first plan's view models: LightGBM (A), Transformer (B), GNN (C) |
| `30`, `31`, `31b` | ART attacks in feature space, and rungs 3 to 5 under them |
| `32`, `33` | packet tables and the black-box packet sweep |
| `34`, `35` | tier 1 (ART realized as packets) and tier 2 (white-box packet PGD) |
| `36`, `37`, `diag/` | the verified evasions: tracing, holding C2 during floods, cover traffic |

## Running

From this folder, with the shared environment:

```
..\.venv\Scripts\python.exe -m pytest tests -q
..\.venv\Scripts\python.exe scripts\27_gotham_rung4.py
```

Run one heavy script at a time: each loads the whole detector. `REPLICATE.md` lists every command.

## Demo: the live rung 4 console

`web/` is a small web app that runs the detector live. It is idle until a test case runs; then
every tick the backend takes the case's next minutes of traffic, runs the three real view models on
them (the saved LightGBM, Transformer and GNN of fold 0, seed 42), and rung 4 decides every window
from their scores.

| Part | What it is |
| --- | --- |
| `web/server/live.py` | the live scorer: LightGBM on the minute's flow rows, the Transformer on their packet sequences, the GNN on the minute's hosts and their two-hop graph neighbourhood. `scripts/diag/live_scorer_gate.py` checks it against the saved outputs: LightGBM bit-exact, the networks within 1.2e-7, rung 4 identical on all 10,293 fold 0 windows |
| `src/acre/rung4.py` | rung 4 as a standalone decision layer; `tests/test_rung4_gate.py` checks it reproduces the stored rung 4 verdicts window by window on every fold and seed |
| `scripts/38_gotham_demo_cases.py` | builds the five test cases once (about 4 minutes, needs `E:/gotham`): for the attacked cases (3 to 5), the re-extracted flow rows, packet sequences and graph that the models then score live, written to `artifacts/demo/` |
| `web/server/` | FastAPI: `POST /api/cases/{n}/run` streams a test case through the models over a WebSocket, about once a second, and reports accuracy, recall and false positive rate |
| `web/client/` | React, Vite, GSAP: the landing page, the console with the test cases, and the results dashboard |

The false alarms the console prints on benign windows are rung 4's real ones (about 3% on fold 0):
82% of them come from two video devices, the street camera's upload (flagged by the Transformer)
and the stream consumer that receives it (flagged by the GNN).

The five cases, and what rung 4 does with each:

| Case | Traffic | Rung 4 on the case's attack windows |
| --- | --- | --- |
| 1 Normal traffic | 120 minutes of benign held-out traffic | no attacks; false positive rate only |
| 2 Malicious traffic | every fold 0 attack minute, unmodified | 1,029 of 1,065 flagged |
| 3 Realizable traffic | the black-box sweep's 20x slower setting (script 33) | 5,682 of 6,398 flagged |
| 4 Realizable adversarial traffic | merlin C2 with the tier 2 white-box edit (script 35) | 136 of 138 C2 windows flagged |
| 5 C2 traffic that evaded | merlin C2 held during floods with 40 long-lived DNS/NTP cover flows (script 37) | 0 of 142 |

Run it (from this folder):

```
powershell -ExecutionPolicy Bypass -File web\run.ps1
```

then open http://127.0.0.1:8000. For development, run the API
(`..\.venv\Scripts\python.exe -m uvicorn web.server.app:app --port 8000`) and, in `web/client`,
`npm run dev` (port 5173, proxied to the API).
