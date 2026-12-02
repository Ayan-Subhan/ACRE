"""If modal-vector overlap predicts transfer, do overlap clusters make a usable pooling unit?

A pooling unit for calibration has to satisfy two separate requirements, and the earlier
42-pair test only measured the first:

  1. members must transfer to each other, so a threshold calibrated on the pool holds for
     every device in it. Overlap predicts this at rho -0.866; device family does not.
  2. the pool needs n_cal >= 199, so 796 benign windows at a 25% slice, or the threshold
     saturates at the calibration maximum and the budget silently tightens to 1/(n_cal+1).
     Family pooling does achieve this, for 9 of its 12 groups.

So the open question is not which predicts transfer. It is whether overlap clusters are
also big enough to certify the budget. If they are, they beat the family unit on both
counts. If they transfer well but come out too small, the answer is a hybrid and neither
of us should be picking a side.

Clusters are connected components of the graph joining devices whose benign windows share
at least `tau` of their probability mass, measured as histogram intersection over exact
feature vectors. Connected components rather than a fixed k, because the number of traffic
shapes in the dataset is not known in advance and should not be assumed.
"""
from __future__ import annotations

import glob
import itertools
import math
import os
import sys

import numpy as np
import pandas as pd

HOSTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "data", "processed", "gotham", "hosts")
FEATURES = ["pkts_out", "bytes_out", "syn_out", "flows_started",
            "n_dsts", "n_dports", "syn_share", "gap_mean_s", "gap_cv"]
ALPHA = 0.01


def band(n_cal: int) -> str:
    if n_cal < 99:
        return "uncertifiable"
    return "saturated" if n_cal <= 198 else "interior"


def family(device: str) -> str:
    return device.rstrip("0123456789").rstrip("-")


def components(devices: list[str], overlap: dict, tau: float) -> list[list[str]]:
    parent = {d: d for d in devices}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for (a, b), value in overlap.items():
        if value >= tau:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb
    groups: dict[str, list[str]] = {}
    for d in devices:
        groups.setdefault(find(d), []).append(d)
    return sorted(groups.values(), key=len, reverse=True)


def main() -> int:
    dists, counts = {}, {}
    for path in sorted(glob.glob(os.path.join(HOSTS, "*.parquet"))):
        device = os.path.basename(path)[:-8]
        frame = pd.read_parquet(path)
        # Absence is filled with -1 before the vectors are counted. Here that is correct
        # rather than a compromise: this is an equivalence-class key, not a model input,
        # and two windows that are both unmeasurable ARE the same shape. It has to be
        # filled with something, because value_counts drops rows holding NaN and would
        # silently delete 39% of them. -1 is used rather than 0 only so the key matches
        # what the models are given elsewhere.
        rows = frame.loc[frame["label"] == "Benign", FEATURES].fillna(-1.0)
        if rows.empty:
            continue
        dist = rows.round(6).value_counts(normalize=True)
        # Guard, not decoration. If the fill above is ever removed or moved, value_counts
        # silently drops every row with a missing key, which is 84% of them for gap_cv.
        # The surviving windows share no exact vectors across devices, so every overlap
        # computes as exactly 0.0 and the sweep concludes that no device shares a traffic
        # shape with any other and per-device calibration is forced. That is the opposite
        # of the finding and it looks like a clean result rather than a failure, so it
        # gets an assertion rather than a comment.
        if not math.isclose(float(dist.sum()), 1.0, abs_tol=1e-9):
            raise SystemExit(f"{device}: grouped mass {dist.sum():.6f} is not 1.0, so "
                             f"rows with a missing key were dropped")
        dists[device] = dist
        counts[device] = len(rows)
    devices = sorted(dists)
    print(f"{len(devices)} devices with benign windows, "
          f"{sum(counts.values()):,} benign windows total\n")

    overlap = {}
    for a, b in itertools.combinations(devices, 2):
        pa, pb = dists[a], dists[b]
        shared = pa.index.intersection(pb.index)
        overlap[(a, b)] = (float(sum(min(pa[v], pb[v]) for v in shared))
                           if len(shared) else 0.0)
    values = np.array(list(overlap.values()))
    print(f"pairwise overlap over {len(overlap):,} pairs: "
          f"median {np.median(values):.3f}, "
          f"share at zero {100*float((values == 0).mean()):.1f}%, "
          f"share above 0.5 {100*float((values > 0.5).mean()):.1f}%\n")

    print("=== family pooling, the incumbent ===")
    fam_groups: dict[str, list[str]] = {}
    for d in devices:
        fam_groups.setdefault(family(d), []).append(d)
    fam_rows = []
    for name, members in fam_groups.items():
        n = sum(counts[m] for m in members)
        fam_rows.append((name.replace("iotsim-", ""), len(members), n, int(0.25 * n),
                         band(int(0.25 * n))))
    fam = pd.DataFrame(fam_rows, columns=["group", "devices", "benign", "n_cal", "band"])
    print(f"  {len(fam)} groups: " + ", ".join(
        f"{k} {v}" for k, v in fam["band"].value_counts().items()))
    # Worst case inside a family is what a single pooled threshold has to survive.
    fam_min = [min(overlap.get((a, b), overlap.get((b, a), 1.0))
                   for a, b in itertools.combinations(sorted(m), 2))
               for m in fam_groups.values() if len(m) > 1]
    print(f"  weakest within-group overlap, per multi-device group: "
          + ", ".join(f"{v:.3f}" for v in sorted(fam_min)))

    print("\n=== overlap clusters, at several thresholds ===")
    print(f"{'tau':>6}{'groups':>8}{'interior':>10}{'saturated':>11}"
          f"{'uncert.':>9}{'weakest within-group':>22}")
    scored = []
    for tau in (0.2, 0.3, 0.4, 0.5, 0.6, 0.7):
        groups = components(devices, overlap, tau)
        rows = [(len(g), sum(counts[m] for m in g)) for g in groups]
        bands = pd.Series([band(int(0.25 * n)) for _, n in rows]).value_counts()
        weakest = min(
            (min(overlap.get((a, b), overlap.get((b, a), 1.0))
                 for a, b in itertools.combinations(sorted(g), 2))
             for g in groups if len(g) > 1), default=float("nan"))
        print(f"{tau:>6.1f}{len(groups):>8}{bands.get('interior', 0):>10}"
              f"{bands.get('saturated', 0):>11}{bands.get('uncertifiable', 0):>9}"
              f"{weakest:>22.3f}")
        scored.append((bands.get("uncertifiable", 0), -weakest, tau, groups))

    # No threshold reaches zero uncertifiable groups, so the criterion is: fewest
    # uncertifiable, then strongest weakest-within-group overlap. Stating it explicitly
    # because an earlier version of this script looked for zero, never found it, silently
    # fell back to a fixed tau, and then printed a header claiming the thing it had
    # failed to find.
    scored.sort(key=lambda r: (r[0], r[1]))
    _, _, tau, groups = scored[0]
    print(f"\n=== clusters at tau = {tau}: fewest uncertifiable groups, then strongest "
          f"weakest-link overlap ===")
    for g in groups:
        n = sum(counts[m] for m in g)
        fams = sorted({family(m).replace("iotsim-", "") for m in g})
        print(f"  {len(g):>2} device(s), {n:>6,} benign, n_cal {int(0.25*n):>5}, "
              f"{band(int(0.25*n)):<14} families: {', '.join(fams)}")
    mixed = sum(1 for g in groups
                if len({family(m) for m in g}) > 1)
    print(f"\n  clusters spanning more than one family: {mixed} of {len(groups)}")
    print("  a cluster that mixes families is a case where the family unit would have "
          "split\n  devices that calibrate for each other")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
