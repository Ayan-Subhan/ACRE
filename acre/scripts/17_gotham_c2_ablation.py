"""Is C2 separable because it beacons, or just because it sends more?

C2 windows carry a median of 26 packets out against 5 for benign, so a detector could
reach a good C2 number on packet volume alone. That would be the wrong kind of win: volume
is cheap for an attacker to move, since beaconing less often lowers it, so a volume-based
C2 result undercuts the cost-asymmetry claim instead of supporting it. The feature that is
genuinely expensive for a beacon to fake is its periodicity, which view C already carries
as gap_mean_s and gap_cv.

So the question is whether C2 survives having the volume features taken away.

Two controls matter and both are applied:

  Device confounding. C2 appears on only 6 of the 78 devices. Comparing its windows against
  benign windows from all 78 would partly measure "these 6 devices against the rest", so
  benign windows are drawn only from those same 6 devices.

  Device leakage. Scores come from leave-one-device-out cross-validation, so no model is
  ever tested on a device it was fitted on. With 6 devices that is 6 folds.
"""
from __future__ import annotations

import glob
import os
import sys
import warnings

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import LeaveOneGroupOut

warnings.filterwarnings("ignore")

HOSTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "data", "processed", "gotham", "hosts")
SEED = 0

VOLUME = ["pkts_out", "bytes_out"]
FLOW_GAP = ["gap_mean_s", "gap_cv"]
FANOUT = ["n_dsts", "n_dports", "flows_started"]
FLAGS = ["syn_out", "syn_share"]
# Packet inter-arrivals, added after the flow-start gaps turned out to be zero for 84% of
# windows. These three are NOT interchangeable as evidence. ipt_n is a packet count by
# another name and ipt_mean_s is roughly the window length over that count, so both
# smuggle volume back in through the side door. Only ipt_cv measures shape rather than
# amount: how regular the spacing is, independent of how much was sent. A C2 result that
# needs ipt_n or ipt_mean_s is still a volume result.
IPT_RATE = ["ipt_mean_s", "ipt_n"]
IPT_SHAPE = ["ipt_cv"]
ALL = VOLUME + FLOW_GAP + FANOUT + FLAGS + IPT_RATE + IPT_SHAPE

SETS = {
    "volume only": VOLUME,
    "flow-start gaps only": FLOW_GAP,
    "ipt_cv only (pure regularity)": IPT_SHAPE,
    "both CVs (gap_cv + ipt_cv)": ["gap_cv"] + IPT_SHAPE,
    "fan-out only": FANOUT,
    "regularity + fan-out, no volume": IPT_SHAPE + FLOW_GAP + FANOUT,
    "all minus volume and ipt rate": FLOW_GAP + FANOUT + FLAGS + IPT_SHAPE,
    "everything": ALL,
}


def auc_loDo(frame: pd.DataFrame, features: list[str]) -> tuple[float, float, list]:
    """Leave-one-device-out AUC: pooled, mean of folds, and every fold.

    The classifier is a histogram gradient booster rather than the plain one, because
    the periodicity columns now carry NaN for "not measurable" and this is the family
    that branches on absence natively. That is also what view C will use, so the test
    and the real model treat missingness the same way. The earlier version imputed
    nothing because the extractor wrote a sentinel zero, which is exactly the bug.

    All three numbers come back because pooling and averaging disagree whenever one fold
    fails badly, and that disagreement was itself a finding.
    """
    X = frame[features].to_numpy(dtype="float64")
    y = frame["is_c2"].to_numpy()
    groups = frame["device"].to_numpy()
    scores = np.full(len(frame), np.nan)
    per_fold = []
    for train, test in LeaveOneGroupOut().split(X, y, groups):
        if len(np.unique(y[train])) < 2:
            continue
        model = HistGradientBoostingClassifier(random_state=SEED, max_iter=120)
        model.fit(X[train], y[train])
        p = model.predict_proba(X[test])[:, 1]
        scores[test] = p
        if len(np.unique(y[test])) > 1:
            per_fold.append(float(roc_auc_score(y[test], p)))
    ok = ~np.isnan(scores)
    if len(np.unique(y[ok])) < 2:
        return float("nan"), float("nan"), []
    return (float(roc_auc_score(y[ok], scores[ok])),
            float(np.mean(per_fold)) if per_fold else float("nan"),
            sorted(per_fold))


def main() -> int:
    frames = [pd.read_parquet(p) for p in glob.glob(os.path.join(HOSTS, "*.parquet"))]
    hosts = pd.concat(frames, ignore_index=True)

    c2_devices = sorted(hosts.loc[hosts["label"] == "C2", "device"].unique())
    pool = hosts[hosts["device"].isin(c2_devices)
                 & hosts["label"].isin(["C2", "Benign"])].copy()
    pool["is_c2"] = (pool["label"] == "C2").astype(int)

    print(f"C2 appears on {len(c2_devices)} device(s): " + ", ".join(
        d.replace("iotsim-", "") for d in c2_devices))
    print(f"\nbenign windows restricted to those same devices, so the comparison is not "
          f"\nmeasuring one set of devices against another.\n")
    print(pool.groupby("device")["is_c2"].agg(
        windows="size", c2="sum").assign(
        benign=lambda t: t["windows"] - t["c2"]).to_string())
    print(f"\ntotal: {int(pool['is_c2'].sum()):,} C2 against "
          f"{int((1 - pool['is_c2']).sum()):,} benign\n")

    # Single-feature AUC is computed on the rows where the feature is DEFINED, and the
    # coverage is printed beside it. Scoring the whole population would need the NaN
    # filled, and whatever value were chosen would be doing some of the separating, which
    # is how the sentinel zero produced a spurious 0.837 coupling in the first place.
    print("=== single features, on the rows where each is defined ===")
    print(f"{'feature':<16}{'defined':>9}{'C2 median':>13}{'benign median':>15}{'AUC':>8}")
    for feature in ALL:
        ok = pool[feature].notna()
        sub = pool[ok]
        a = float(sub.loc[sub["is_c2"] == 1, feature].median())
        b = float(sub.loc[sub["is_c2"] == 0, feature].median())
        auc = (roc_auc_score(sub["is_c2"], sub[feature])
               if sub["is_c2"].nunique() > 1 else float("nan"))
        print(f"{feature:<16}{100*ok.mean():>8.1f}%{a:>13,.3f}{b:>15,.3f}{auc:>8.3f}")

    print("\n=== feature sets, leave-one-device-out ===")
    print("the worst fold is the number that matters: the detector has to work on a")
    print("device it has not seen, so an average hides the one device it fails on\n")
    print(f"  {'set':<32}{'pooled':>8}{'mean':>7}{'worst':>7}   per-fold")
    for name, features in SETS.items():
        pooled, mean, folds = auc_loDo(pool, features)
        worst = min(folds) if folds else float("nan")
        print(f"  {name:<32}{pooled:>8.3f}{mean:>7.3f}{worst:>7.3f}   "
              + " ".join(f"{x:.2f}" for x in folds))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
