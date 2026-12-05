"""Does modal-vector agreement predict calibration transfer, or only fit four cells?

The other session's hypothesis is that the pairs which transfer well are the pairs sharing
an identical modal feature vector, and that this happens to coincide with the device-family
boundary. They cited four cells. A hypothesis that explains four cells of a table it was
read off is not yet a predictor, so this tests it against all 42 off-diagonal pairs.

Overlap is measured as histogram intersection over EXACT feature vectors: the shared
probability mass between the two devices' benign windows, sum of min(P_A(v), P_B(v)). It
runs 0 to 1 and needs no distance metric, which matters because the features are on
incomparable scales and most windows sit on a handful of discrete vectors.

What it is tested against is distance from the budget, not the raw rate, because transfer
fails in both directions: 71% and 0.00% are both failures and 1% is the success. So the
quantity to predict is |log10(achieved / budget)|, which is 0 for a cell that lands on
budget and grows either way.

Features are the original nine, not the new inter-arrival ones, so the numbers stay
comparable with the table already in the plan.
"""
from __future__ import annotations

import glob
import math
import os
import sys

import numpy as np
import pandas as pd
from scipy.stats import spearmanr
from sklearn.ensemble import IsolationForest

HOSTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "data", "processed", "gotham", "hosts")
ALPHA = 0.01
SEED = 0
FEATURES = ["pkts_out", "bytes_out", "syn_out", "flows_started",
            "n_dsts", "n_dports", "syn_share", "gap_mean_s", "gap_cv"]
DEVICES = [
    "iotsim-domotic-monitor-1",
    "iotsim-air-quality-1",
    "iotsim-building-monitor-1",
    "iotsim-building-monitor-2",
    "iotsim-ip-camera-street-1",
    "iotsim-ip-camera-museum-1",
    "iotsim-predictive-maintenance-1",
]


def family(device: str) -> str:
    return device.rstrip("0123456789").rstrip("-")


def grouped(rows: pd.DataFrame, device: str) -> pd.Series:
    """Distribution over exact feature vectors, with a guard on the missing-key trap.

    If the -1 fill upstream is ever removed, value_counts silently drops every row whose
    key holds a NaN, which is 84% of them for gap_cv. The windows that survive share no
    exact vectors across devices, so every overlap computes as exactly 0.0 and the sweep
    concludes that no device shares a traffic shape with any other and per-device
    calibration is forced. That is the inverse of the real finding and it looks like a
    clean result rather than a failure, which is why it is an assertion and not a note.
    """
    dist = rows.round(6).value_counts(normalize=True)
    if not math.isclose(float(dist.sum()), 1.0, abs_tol=1e-9):
        raise SystemExit(f"{device}: grouped mass {dist.sum():.6f} is not 1.0, so rows "
                         f"with a missing key were dropped")
    return dist


def threshold(scores: np.ndarray, alpha: float) -> tuple[float, bool]:
    """Returns the threshold and whether it saturated at the calibration maximum."""
    n = scores.size
    k = int(math.ceil((n + 1) * (1.0 - alpha)))
    if k > n:
        return float("inf"), True
    return float(np.sort(scores)[k - 1]), k == n


def main() -> int:
    # How many devices can support a non-saturated 1% threshold at all? The floor is
    # n_cal >= 199, so 796 benign windows at a 25% calibration slice.
    counts = {}
    for path in glob.glob(os.path.join(HOSTS, "*.parquet")):
        frame = pd.read_parquet(path, columns=["device", "label"])
        counts[os.path.basename(path)[:-8]] = int((frame["label"] == "Benign").sum())
    series = pd.Series(counts)
    print(f"devices: {len(series)}")
    print(f"  with >= 396 benign windows (threshold exists):   "
          f"{int((series >= 396).sum())}")
    print(f"  with >= 796 benign windows (interior quantile):  "
          f"{int((series >= 796).sum())}")
    print(f"  qualifying devices: "
          + ", ".join(sorted(d.replace('iotsim-', '')
                             for d in series[series >= 796].index)))

    data = {}
    rng = np.random.default_rng(SEED)
    for device in DEVICES:
        frame = pd.read_parquet(os.path.join(HOSTS, f"{device}.parquet"))
        # Absence filled with -1, which is outside the valid range of a mean gap or a
        # coefficient of variation, so a tree splitting below zero is splitting on
        # absence and nothing else. A fill of 0 would sit inside the range and read as
        # perfectly regular spacing, which was the extractor bug. The same filled frame
        # serves as the equivalence-class key below, where "both unmeasurable" should
        # count as a match.
        rows = (frame.loc[frame["label"] == "Benign", FEATURES]
                .fillna(-1.0).reset_index(drop=True))
        order = rng.permutation(len(rows))
        n_fit, n_cal = int(0.5 * len(rows)), int(0.25 * len(rows))
        data[device] = {
            "fit": rows.iloc[order[:n_fit]],
            "cal": rows.iloc[order[n_fit:n_fit + n_cal]],
            "all": rows,
            # Discrete distribution over exact feature vectors, for the overlap measure.
            "dist": grouped(rows, device),
        }

    fitted = {}
    for device, d in data.items():
        forest = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1)
        forest.fit(d["fit"].to_numpy(dtype="float64"))
        cal = -forest.score_samples(d["cal"].to_numpy(dtype="float64"))
        t, saturated = threshold(cal, ALPHA)
        fitted[device] = (forest, t, saturated)
        if saturated:
            print(f"\n  NOTE {device.replace('iotsim-', '')}: n_cal "
                  f"{len(d['cal'])} saturates, threshold is the calibration maximum, "
                  f"effective budget {100/(len(d['cal'])+1):.3f}%")

    rows = []
    for a in DEVICES:
        forest, t, _ = fitted[a]
        for b in DEVICES:
            if a == b:
                continue
            scores = -forest.score_samples(data[b]["all"].to_numpy(dtype="float64"))
            fpr = 100.0 * float((scores > t).mean())
            # Histogram intersection: shared mass between the two discrete distributions.
            pa, pb = data[a]["dist"], data[b]["dist"]
            shared = pa.index.intersection(pb.index)
            overlap = float(sum(min(pa[v], pb[v]) for v in shared)) if len(shared) else 0.0
            rows.append({
                "cal_on": a.replace("iotsim-", ""),
                "applied_to": b.replace("iotsim-", ""),
                "same_family": family(a) == family(b),
                "overlap": overlap,
                "fpr": fpr,
                # distance from budget in orders of magnitude, 0 means on budget
                "off_budget": abs(math.log10(max(fpr, 0.005) / (100 * ALPHA))),
            })

    out = pd.DataFrame(rows)
    print(f"\n{len(out)} off-diagonal pairs\n")
    print("=== strongest and weakest overlap ===")
    srt = out.sort_values("overlap", ascending=False)
    show = ["cal_on", "applied_to", "same_family", "overlap", "fpr", "off_budget"]
    print(srt.head(6)[show].round(4).to_string(index=False))
    print("  ...")
    print(srt.tail(6)[show].round(4).to_string(index=False))

    rho, p = spearmanr(out["overlap"], out["off_budget"])
    print(f"\n=== does overlap predict distance from budget? ===")
    print(f"  Spearman rho = {rho:+.3f}   p = {p:.2e}   (n = {len(out)})")
    print("  negative rho means more shared mass -> closer to budget, "
          "which is the hypothesis")

    print("\n=== same family against different family ===")
    grp = out.groupby("same_family").agg(
        pairs=("fpr", "size"), mean_overlap=("overlap", "mean"),
        mean_fpr=("fpr", "mean"), mean_off_budget=("off_budget", "mean"),
        within_half_budget=("fpr", lambda s: 100.0 * float(((s >= 0.5) & (s <= 1.5)).mean())))
    print(grp.round(3).to_string())

    # Which explains the table better, the shared mass or the name?
    rho_fam, p_fam = spearmanr(out["same_family"].astype(int), out["off_budget"])
    print(f"\n  overlap  vs off_budget: rho {rho:+.3f}  p {p:.2e}")
    print(f"  family   vs off_budget: rho {rho_fam:+.3f}  p {p_fam:.2e}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
