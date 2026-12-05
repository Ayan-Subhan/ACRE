"""Does a false-alarm threshold calibrated on one device hold on another?

The question the report needs settled is not how far apart two devices' benign traffic
sits in some distribution distance. That number would be large and would not say what to
do about it. The decision-relevant number is in the units of the guarantee itself:
calibrate a 1 percent false-alarm budget on device A's benign host-windows, then measure
the false-alarm rate actually achieved on device B's benign host-windows.

  achieved near 1 percent  -> per-site calibration is a precaution
  achieved at 5 percent    -> the guarantee does not transfer, calibration is required
  achieved at 0.1 percent  -> the threshold is far too loose off-site, detection is lost

Method is split conformal, done properly so the diagonal is a real control:
  A is cut into three disjoint slices. fit (50 percent) trains the scorer, cal (25
  percent) sets the threshold at the ceil((n+1)(1-alpha))-th smallest score, and test (25
  percent) is never seen by either. The diagonal cell reports the achieved rate on A's own
  held-out test slice, which should land near the budget by construction. Any off-diagonal
  cell reports the achieved rate on every benign window of a different device, where there
  is no leakage to worry about.

Only view C features are used, because view C is the one the host-window decision rests
on. Nothing is scaled: an isolation forest splits on raw values and is invariant to the
per-feature scale, which matters here because bytes_out runs to millions while syn_share
is bounded in [0, 1].
"""
from __future__ import annotations

import glob
import os
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

HOSTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "data", "processed", "gotham", "hosts")
ALPHA = 0.01          # the false-alarm budget being calibrated to
SEED = 0

# View C's features. device, scenario, window, meta_host and every label column are
# identifiers or targets, never inputs.
FEATURES = ["pkts_out", "bytes_out", "syn_out", "flows_started",
            "n_dsts", "n_dports", "syn_share", "gap_mean_s", "gap_cv"]

# The periodicity columns carry NaN for "not measurable" and an isolation forest cannot
# take NaN, so absence is filled with -1. That lies outside the valid range of a mean gap
# or a coefficient of variation, so a split below zero is unambiguously a split on
# absence. Filling with 0 instead would sit INSIDE the valid range and read as perfectly
# regular spacing, which is the extractor bug this whole change replaced.
#
# This table was first produced while the extractor still wrote a sentinel 0.0, and it
# does NOT reproduce bit-for-bit now, because an isolation forest draws each split
# threshold uniformly between a feature's observed min and max. Moving the sentinel from
# 0.0 to -1.0 preserves every value's RANK but moves that min, so the random thresholds
# land differently and the trees genuinely differ. Three repairs were measured against
# the original, which had diagonal mean 0.57%, transfer mean 10.63%, transfer max 71.26%
# and 26.2% of pairs within half a budget:
#   fill -1, these 9 features      0.51%   10.07%   71.26%   23.8%   <- closest, used here
#   fill -1 plus absence flags     0.65%    7.52%   27.31%   16.7%
#   drop the two gap columns       0.62%    9.91%   47.85%   11.9%
# Agreement with the original is NOT why this repair is preferred. The original came from
# an encoding we established was defective, so matching it is no evidence of correctness.
# What justifies it is invariance to the fill constant, and that invariance is partial.
# Filling at -1, -10, -999, -1e6 and -1e12, twelve orders of magnitude:
#   blowout cell      71.26% at every constant        <- invariant, a measurement
#   diagonal max       1.56% at every constant        <- invariant
#   diagonal mean      0.51% to 0.63%
#   transfer mean     10.07% to 11.73%
#   within half       19.0% to 23.8%
#   worst single cell moves by up to 24.5 points between constants
# So the two headline figures are measurements and the rest of the table is partly an
# artefact of the constant chosen, which has to be named wherever a cell is quoted. The
# large magnitudes converge, -1e6 and -1e12 being identical, and -1 is the outlier among
# them rather than the typical case.
# That cells move 24 points on the encoding of ABSENCE also says the forest is reading
# absence heavily, which is a reason to trust the eventual view C model, which handles
# missingness natively, over this stand-in rather than the other way round.
# The other two arguments for the fill stand on their own: it keeps the 15.68% of windows
# where the gap pair is measurable, which dropping the columns discards, and the absence
# flags are redundant once the fill is out of range while diluting the feature sampling.
# Every qualitative finding holds under all three repairs and all five constants:
# diagonal at budget, camera columns at zero, catastrophic cross-family blowout.
#
# The fit/cal/test split draws one permutation per device from a single generator in
# DEVICES order, so a device's split depends on its POSITION in that list. Adding or
# reordering devices changes every later device's split and the table with it. Left as is
# because the published table was produced this way; if the list changes, the table has to
# be regenerated rather than partially updated.
MODEL_FEATURES = FEATURES


def prepare(rows: pd.DataFrame) -> pd.DataFrame:
    return rows.fillna(-1.0)

# One representative per device family, largest benign set first, plus a second
# building-monitor so a same-family pair can be read off the matrix as its own control.
DEVICES = [
    "iotsim-domotic-monitor-1",
    "iotsim-air-quality-1",
    "iotsim-building-monitor-1",
    "iotsim-building-monitor-2",
    "iotsim-ip-camera-street-1",
    "iotsim-ip-camera-museum-1",
    "iotsim-predictive-maintenance-1",
]


def conformal_threshold(scores: np.ndarray, alpha: float) -> float:
    """The split-conformal threshold: the ceil((n+1)(1-alpha))-th smallest score.

    Returns inf when the calibration set is too small to support the budget at all,
    which is the honest answer rather than a quantile read off too few points.
    """
    n = scores.size
    k = int(np.ceil((n + 1) * (1.0 - alpha)))
    if k > n:
        return float("inf")
    return float(np.sort(scores)[k - 1])


def benign_windows(device: str) -> pd.DataFrame:
    frame = pd.read_parquet(os.path.join(HOSTS, f"{device}.parquet"))
    return prepare(
        frame.loc[frame["label"] == "Benign", FEATURES]).reset_index(drop=True)


def main() -> int:
    missing = [d for d in DEVICES
               if not os.path.exists(os.path.join(HOSTS, f"{d}.parquet"))]
    if missing:
        print("no extract for: " + ", ".join(missing), file=sys.stderr)
        return 2

    data, rng = {}, np.random.default_rng(SEED)
    print(f"budget alpha = {ALPHA:.0%}   features = {len(FEATURES)}\n")
    print(f"{'device':<34}{'benign':>8}{'fit':>7}{'cal':>7}{'test':>7}")
    for device in DEVICES:
        rows = benign_windows(device)
        order = rng.permutation(len(rows))
        n_fit, n_cal = int(0.5 * len(rows)), int(0.25 * len(rows))
        data[device] = {
            "fit": rows.iloc[order[:n_fit]],
            "cal": rows.iloc[order[n_fit:n_fit + n_cal]],
            "test": rows.iloc[order[n_fit + n_cal:]],
            "all": rows,
        }
        d = data[device]
        print(f"{device:<34}{len(rows):>8,}{len(d['fit']):>7,}"
              f"{len(d['cal']):>7,}{len(d['test']):>7,}")

    # One scorer and one threshold per calibrating device, then applied unchanged to
    # every other device. That is the deployment story being tested: calibrate once on
    # site A, ship the threshold, and see what the false-alarm rate becomes on site B.
    print("\nfitting one scorer per calibrating device ...")
    fitted = {}
    for device, d in data.items():
        forest = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1)
        forest.fit(d["fit"][MODEL_FEATURES].to_numpy(dtype="float64"))
        cal_scores = -forest.score_samples(d["cal"][MODEL_FEATURES].to_numpy(dtype="float64"))
        fitted[device] = (forest, conformal_threshold(cal_scores, ALPHA))

    matrix = pd.DataFrame(index=DEVICES, columns=DEVICES, dtype="float64")
    for a in DEVICES:
        forest, threshold = fitted[a]
        for b in DEVICES:
            rows = data[b]["test"] if a == b else data[b]["all"]
            scores = -forest.score_samples(rows[MODEL_FEATURES].to_numpy(dtype="float64"))
            matrix.loc[a, b] = 100.0 * float((scores > threshold).mean())

    short = {d: d.replace("iotsim-", "") for d in DEVICES}
    out = matrix.rename(index=short, columns=short).round(2)
    print(f"\n=== achieved false-alarm rate, percent, budget {ALPHA:.0%} ===")
    print("rows = device the threshold was calibrated on")
    print("cols = device it was applied to (diagonal = that device's held-out test)\n")
    print(out.to_string())

    diagonal = np.diag(matrix.to_numpy())
    off = matrix.to_numpy()[~np.eye(len(DEVICES), dtype=bool)]
    print(f"\ndiagonal (same device, held out): mean {diagonal.mean():.2f}%  "
          f"min {diagonal.min():.2f}%  max {diagonal.max():.2f}%")
    print(f"off-diagonal (transferred):      mean {off.mean():.2f}%  "
          f"min {off.min():.2f}%  max {off.max():.2f}%")
    budget = 100 * ALPHA
    within = 100.0 * float((np.abs(off - budget) <= 0.5 * budget).mean())
    blown = 100.0 * float((off > 5 * budget).mean())
    dead = 100.0 * float((off < 0.2 * budget).mean())
    print(f"\noff-diagonal pairs within +/-50% of the budget: {within:.1f}%")
    print(f"off-diagonal pairs above 5x the budget:        {blown:.1f}%")
    print(f"off-diagonal pairs below 0.2x the budget:      {dead:.1f}%")

    pair = ("iotsim-building-monitor-1", "iotsim-building-monitor-2")
    print(f"\nsame-family control, {pair[0]} -> {pair[1]}: "
          f"{matrix.loc[pair[0], pair[1]]:.2f}%")
    print(f"the reverse,          {pair[1]} -> {pair[0]}: "
          f"{matrix.loc[pair[1], pair[0]]:.2f}%")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
