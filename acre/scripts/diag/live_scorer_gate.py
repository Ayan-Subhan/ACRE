"""Gate for the demo's live model scorer (web/server/live.py): score every fold 0 test window
minute by minute with the real LightGBM, Transformer and GNN, and compare with the saved model
outputs (artifacts/models/gotham_views_firstplan/fold0_seed42.npz) and the stored rung 4 verdicts.

  python scripts/diag/live_scorer_gate.py
"""
import os
import sys
import time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "src")]
from web.server.live import Scorer, FOLD, SEED  # noqa: E402
from acre.rung4 import Rung4  # noqa: E402

S = Scorer()
print(f"models loaded in {S.load_seconds:.1f} s", flush=True)
W = S.W
z = dict(np.load(os.path.join(ROOT, "artifacts", "models", "gotham_views_firstplan", f"fold{FOLD}_seed{SEED}.npz")))
R = Rung4(z, W, FOLD, SEED)
te = R.te
mins = W.window.to_numpy()[te]
live = {k: np.full(len(W), np.nan) for k in ("a_lgbm_max", "a_lgbm_mean", "b_tf_max", "b_tf_mean", "c_gnn")}
t0, slow = time.time(), []
for m in np.unique(mins):
    nodes = te[mins == m]
    out, st = S.score(nodes, [(S.clean_flows, np.ones(len(nodes), bool))], S.clean_graph)
    for k, v in out.items():
        live[k][nodes] = v
    slow.append(st["seconds"])
print(f"{len(np.unique(mins))} minutes in {time.time() - t0:.1f} s; per minute median {np.median(slow):.3f} s, "
      f"max {max(slow):.2f} s", flush=True)
for k in live:
    a, b = live[k][te], z[k][te]
    nan_same = np.array_equal(np.isnan(a), np.isnan(b))
    d = np.nanmax(np.abs(a - b))
    print(f"{k:12s} NaN pattern equal {nan_same}; max |live - saved| {d:.2e}")
out = R.decide_z(live, te)[0]
stored = pd.read_parquet(os.path.join(ROOT, "artifacts", "adversarial_gotham_real", f"fold{FOLD}_pad0_slow1_split0_alerts.parquet"))
diff = np.flatnonzero(out != stored[f"rung4_s{SEED}"].to_numpy())
print(f"rung 4 from live scores: {np.bincount(out, minlength=3).tolist()} (pass/alert/evasion); "
      f"differs from stored on {len(diff)} of {len(te)} windows")
for i in diff[:10]:
    n = te[i]
    print("  ", W.meta_host.iloc[n], W.window.iloc[n], {k: (live[k][n], z[k][n]) for k in live})
