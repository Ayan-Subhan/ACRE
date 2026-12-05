"""Is a 0.00% transfer cell a loose threshold or a population packed just under the cut?

The claim under test, from the other session: under a forest fitted on domotic-monitor-1,
the street camera's benign windows score ABOVE that monitor's own calibration median, the
camera's single most extreme window still sits just below the 1% threshold, and raising
alpha from 1% to 2% flips the cell from 0.00% to near-total. If that holds, a 0.00% cell is
the most fragile number in the table rather than the safest, and my reading of it as a
loose threshold was wrong.

Checked over 10 redrawn splits, because the whole claim is about fragility and a result
that moves with the split would not support it either way.
"""
from __future__ import annotations

import math
import os
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

HOSTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "data", "processed", "gotham", "hosts")
FEATURES = ["pkts_out", "bytes_out", "syn_out", "flows_started",
            "n_dsts", "n_dports", "syn_share", "gap_mean_s", "gap_cv"]
# See script 13: absence is filled with -1, outside the valid range, so a split below
# zero means absence and nothing else. No separate indicator column, because -1 already
# carries that information and two extra columns measurably dilute the forest's feature
# sampling, which script 13 documents with numbers.
MODEL_FEATURES = FEATURES
CAL_ON = "iotsim-domotic-monitor-1"
APPLY_TO = ["iotsim-ip-camera-street-1", "iotsim-ip-camera-museum-1"]


def benign(device: str) -> pd.DataFrame:
    frame = pd.read_parquet(os.path.join(HOSTS, f"{device}.parquet"))
    rows = frame.loc[frame["label"] == "Benign", FEATURES]
    return rows.fillna(-1.0).reset_index(drop=True)


def threshold(scores: np.ndarray, alpha: float) -> float:
    n = scores.size
    k = int(math.ceil((n + 1) * (1.0 - alpha)))
    return float("inf") if k > n else float(np.sort(scores)[k - 1])


def main() -> int:
    source = benign(CAL_ON)
    targets = {d: benign(d) for d in APPLY_TO}

    rows = []
    for seed in range(10):
        rng = np.random.default_rng(seed)
        order = rng.permutation(len(source))
        n_fit = int(0.5 * len(source))
        n_cal = int(0.25 * len(source))
        fit = source.iloc[order[:n_fit]]
        cal = source.iloc[order[n_fit:n_fit + n_cal]]

        forest = IsolationForest(n_estimators=200, random_state=seed, n_jobs=-1)
        forest.fit(fit[MODEL_FEATURES].to_numpy(dtype="float64"))
        cal_scores = -forest.score_samples(cal[MODEL_FEATURES].to_numpy(dtype="float64"))
        t01 = threshold(cal_scores, 0.01)
        t02 = threshold(cal_scores, 0.02)

        for device, frame in targets.items():
            s = -forest.score_samples(frame[MODEL_FEATURES].to_numpy(dtype="float64"))
            # Where does this device's worst window sit inside the calibration
            # distribution? That is the question a 0.00% rate hides.
            pct_of_max = 100.0 * float((cal_scores < s.max()).mean())
            rows.append({
                "seed": seed, "device": device.replace("iotsim-", ""),
                "cal_median": float(np.median(cal_scores)),
                "tgt_median": float(np.median(s)),
                "tgt_max_pctile": pct_of_max,
                "fpr_a1": 100.0 * float((s > t01).mean()),
                "fpr_a2": 100.0 * float((s > t02).mean()),
            })

    out = pd.DataFrame(rows)
    print(f"calibrated on {CAL_ON.replace('iotsim-', '')}, "
          f"{len(source):,} benign windows, n_cal {int(0.25*len(source))}\n")
    print("per split:\n")
    print(out.round(4).to_string(index=False))

    print("\n=== averaged over the 10 splits ===")
    agg = out.groupby("device")[["cal_median", "tgt_median", "tgt_max_pctile",
                                 "fpr_a1", "fpr_a2"]].mean()
    print(agg.round(3).to_string())

    print("\nreadings:")
    for device, r in agg.iterrows():
        verdict = ("packed just under the cut"
                   if r["fpr_a1"] < 1.0 and r["fpr_a2"] > 50.0
                   else "not the packed-under-cut pattern")
        print(f"  {device}: target median {r['tgt_median']:.4f} vs calibration median "
              f"{r['cal_median']:.4f}")
        print(f"    worst target window sits at calibration percentile "
              f"{r['tgt_max_pctile']:.2f}")
        print(f"    achieved FPR: {r['fpr_a1']:.2f}% at alpha 1%, "
              f"{r['fpr_a2']:.2f}% at alpha 2%   -> {verdict}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
