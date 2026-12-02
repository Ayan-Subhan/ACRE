"""Independent re-derivation of the measured claims in docs/gotham-implementation-plan.md.

This is a second implementation, written without reference to scripts 13 to 18, and its
purpose is to disagree with them where they are wrong. Most of the figures in sections
3.3, 4.1 and 5.1 of the plan are two-implementation results, and this is the other
implementation. Several of the claims in that document were corrected because these two
disagreed and the disagreement was chased to its cause.

Everything here runs on the CURRENT encoding, in which the four periodicity columns
carry NaN where they are not measurable rather than 0.0. That matters more than it
sounds:

  * IsolationForest rejects NaN, so the calibration scorer in check 1 needs a repair,
    and the three available ones disagree by up to 23 points on the headline cell.
    This script uses the one section 5.1 standardises on: fill absences with an
    out-of-range constant and keep all 9 features. The invariance that justifies it is
    PARTIAL, and the distinction matters when quoting from the table. The blowout cell
    at 71.26% and the diagonal maximum at 1.56% are identical at -1, -10, -999, -1e6
    and -1e12, and 29 of the 49 cells are invariant across all five, so those are
    measurements; check 1 asserts the first of them. The diagonal mean, the transfer
    mean and the within-budget share are NOT invariant. The instability is concentrated,
    not diffuse: of the 20 cells that move, 3 swing by 16 to 24 points and all 3 are a
    threshold applied to predictive-maintenance-1, while the other 17 move by under 1.5
    points. Any cell quoted has to name the fill. The fill also keeps the
    15.68% of windows where the gap pair is genuinely measurable. Dropping the gap pair instead halves the blowout to
    47.85%; adding absence-indicator columns on top of the fill drops it to 27.31%,
    because the indicators are redundant once the fill is out of range and the extra
    columns dilute the forest's feature sampling. Check 1 asserts the invariance.
  * The overlap measure groups on exact feature vectors. Grouping that drops rows with
    a missing key, which is the pandas default, keeps only the 16% to 36% of windows
    with measurable gaps, and those share no exact vectors across devices, so every
    overlap collapses to exactly 0.000. That reads as a clean finding and is the
    opposite of the truth. Every groupby here passes dropna=False and check 2 asserts
    that the grouped mass is 1.0.

Usage, from anywhere:
    python acre/scripts/19_gotham_independent_verification.py [--out <hosts dir>]
"""
from __future__ import annotations

import argparse
import glob
import os
import sys

import numpy as np
import pandas as pd
from scipy.stats import spearmanr
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import LeaveOneGroupOut

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_HOSTS = os.path.join(HERE, "..", "data", "processed", "gotham", "hosts")

# All 9 features, with absences filled out of range for the scorer. The overlap
# measure uses the same 9 but keeps NaN as a group key, since groupby can.
SCORER = ["pkts_out", "bytes_out", "syn_out", "flows_started",
          "n_dsts", "n_dports", "syn_share", "gap_mean_s", "gap_cv"]
OVERLAP = SCORER
FILL = -1.0
PERIODICITY = ["gap_mean_s", "gap_cv", "ipt_mean_s", "ipt_cv"]
ALPHA = 0.01

PILOT = [("dom-1", "iotsim-domotic-monitor-1"), ("air-1", "iotsim-air-quality-1"),
         ("bld-1", "iotsim-building-monitor-1"), ("bld-2", "iotsim-building-monitor-2"),
         ("cam-st-1", "iotsim-ip-camera-street-1"),
         ("cam-mus-1", "iotsim-ip-camera-museum-1"),
         ("pred-1", "iotsim-predictive-maintenance-1")]
FAMILY = {s: d.replace("iotsim-", "").rsplit("-", 1)[0] for s, d in PILOT}


def load(hosts: str) -> pd.DataFrame:
    files = sorted(glob.glob(os.path.join(hosts, "*.parquet")))
    if not files:
        raise SystemExit(f"no host parquet files under {hosts}")
    return pd.concat([pd.read_parquet(p) for p in files], ignore_index=True)


def dist(frame: pd.DataFrame, feats: list[str]) -> pd.Series:
    """Normalised distribution over exact feature vectors, NaN kept as a key."""
    g = frame[feats].groupby(feats, dropna=False).size()
    return g / g.sum()


def overlap(a: pd.Series, b: pd.Series) -> float:
    x, y = a.align(b, fill_value=0.0)
    return float(np.minimum(x.to_numpy(), y.to_numpy()).sum())


def check0_encoding(H: pd.DataFrame) -> None:
    print("=== 0. encoding: every absence is NaN, no absence is 0.0 ===")
    for c in PERIODICITY:
        n, z = int(H[c].isna().sum()), int((H[c] == 0.0).sum())
        print(f"  {c:<12} NaN {n:>6,} ({100*n/len(H):5.2f}%)  genuine 0.0 {z}  "
              f"measurable {100*H[c].notna().mean():5.2f}%")
        assert z == 0, f"{c} has {z} genuine zeros; the bijection argument breaks"
    assert bool((H.ipt_cv.isna() == (H.pkts_out < 3)).all()), "ipt_cv absence is not pkts_out<3"
    assert bool((H.ipt_n == H.pkts_out - 1).all()), "ipt_n is not pkts_out-1"
    print("  ipt_cv absent exactly when pkts_out < 3: True")
    print("  ipt_n == pkts_out - 1 in every window: True   (so ipt_n is a volume feature)")


def check1_calibration(H: pd.DataFrame) -> dict:
    print("\n=== 1. a threshold calibrated on one device, applied to another ===")
    print(f"    split conformal, 1% budget, isolation forest on all 9 features with")
    print(f"    absences filled at {FILL}, 50/25/25 per device, diagonal on the held-out slice")
    rng = np.random.default_rng(0)
    fit, thr, test, ben, perm = {}, {}, {}, {}, {}
    for short, dev in PILOT:
        b = H[(H.device == dev) & (H.label == "Benign")]
        ben[short] = b
        X = b[SCORER].fillna(FILL).to_numpy("float64")
        i = rng.permutation(len(X))
        perm[short] = i
        nf, nc = int(0.50 * len(X)), int(0.25 * len(X))
        clf = IsolationForest(n_estimators=200, random_state=0).fit(X[i[:nf]])
        cal = np.sort(-clf.score_samples(X[i[nf:nf + nc]]))
        k = min(int(np.ceil((len(cal) + 1) * (1 - ALPHA))), len(cal))
        fit[short], thr[short], test[short] = clf, cal[k - 1], X[i[nf + nc:]]

    shorts = [s for s, _ in PILOT]
    print("\n           " + "".join(f"{s:>11}" for s in shorts))
    fpr, diag, off = {}, [], []
    for r in shorts:
        row = []
        for c in shorts:
            X = test[c] if r == c else ben[c][SCORER].fillna(FILL).to_numpy("float64")
            v = 100.0 * float((-fit[r].score_samples(X) > thr[r]).mean())
            row.append(v)
            fpr[(r, c)] = v
            (diag if r == c else off).append(v)
        print(f"{r:<11}" + "".join(f"{v:>11.2f}" for v in row))
    print(f"\n  diagonal   mean {np.mean(diag):.2f}%  max {max(diag):.2f}%")
    print(f"  transfer   mean {np.mean(off):.2f}%  min {min(off):.2f}%  max {max(off):.2f}%")
    within = 100 * sum(1 for v in off if 0.5 <= v <= 1.5) / len(off)
    print(f"  within half a budget: {within:.1f}% of {len(off)} ordered pairs")

    # The repair must not depend on the constant. If this fails, the table is an
    # artefact of the fill value rather than a property of the data. The stored
    # permutation is reused so that only the fill differs: drawing a fresh one here
    # changes the split as well, which made an earlier version of this check fail for
    # the wrong reason.
    blowout = fpr[("cam-st-1", "dom-1")]
    for alt in (-10.0, -999.0):
        X = ben["cam-st-1"][SCORER].fillna(alt).to_numpy("float64")
        i = perm["cam-st-1"]
        nf, nc = int(0.50 * len(X)), int(0.25 * len(X))
        clf = IsolationForest(n_estimators=200, random_state=0).fit(X[i[:nf]])
        cal = np.sort(-clf.score_samples(X[i[nf:nf + nc]]))
        k = min(int(np.ceil((len(cal) + 1) * (1 - ALPHA))), len(cal))
        v = 100.0 * float((-clf.score_samples(
            ben["dom-1"][SCORER].fillna(alt).to_numpy("float64")) > cal[k - 1]).mean())
        assert abs(v - blowout) < 0.01, (
            f"fill {alt} gives {v:.2f}% where {FILL} gives {blowout:.2f}%; the table "
            "depends on the fill constant and is not a measurement")
    print(f"  blowout cell invariant at {blowout:.2f}% across fill constants -1, -10, -999")
    return fpr


def check2_overlap(H: pd.DataFrame, fpr: dict) -> None:
    print("\n=== 2. does modal-vector overlap predict transfer, and does family? ===")
    ds = {}
    for short, dev in PILOT:
        b = H[(H.device == dev) & (H.label == "Benign")]
        d = dist(b, OVERLAP)
        assert abs(d.sum() - 1.0) < 1e-9, (
            f"{short}: grouped mass {d.sum():.4f}, not 1.0. A groupby dropped the NaN "
            "rows; every overlap will come back 0.000 and the finding will invert.")
        ds[short] = d
    shorts = [s for s, _ in PILOT]
    ov, y, fam = [], [], []
    for r in shorts:
        for c in shorts:
            if r == c:
                continue
            ov.append(overlap(ds[r], ds[c]))
            y.append(abs(np.log10(max(fpr[(r, c)], 0.01) / (100 * ALPHA))))
            fam.append(int(FAMILY[r] == FAMILY[c]))
    ro, po = spearmanr(ov, y)
    rf, pf = spearmanr(fam, y)
    print(f"  overlap vs distance from budget: rho {ro:+.3f}  p {po:.1e}  (n={len(ov)} ordered)")
    print(f"  family  vs distance from budget: rho {rf:+.3f}  p {pf:.2f}")
    # the unordered form, since overlap is symmetric and the ordered pairs double it
    uo, uy, uf = [], [], []
    for i, a in enumerate(shorts):
        for b in shorts[i + 1:]:
            uo.append(overlap(ds[a], ds[b]))
            uy.append(abs(np.log10(max(np.mean([fpr[(a, b)], fpr[(b, a)]]), 0.01) / 1.0)))
            uf.append(int(FAMILY[a] == FAMILY[b]))
    ro2, po2 = spearmanr(uo, uy)
    print(f"  overlap, 21 unordered pairs:     rho {ro2:+.3f}  p {po2:.1e}  "
          f"({sum(uf)} same-family pair(s) only)")
    print("\n  the counterexamples, which carry the conclusion rather than the correlation:")
    for a, b in [("bld-1", "bld-2"), ("air-1", "dom-1"), ("cam-st-1", "cam-mus-1")]:
        tag = "same family" if FAMILY[a] == FAMILY[b] else "CROSS-FAMILY"
        print(f"    {a:<10} and {b:<10} overlap {overlap(ds[a], ds[b]):.3f}  "
              f"{fpr[(a,b)]:5.2f}% and {fpr[(b,a)]:5.2f}%   [{tag}]")


def check3_floors(H: pd.DataFrame) -> None:
    print("\n=== 3. can a device certify a 1% budget at all? ===")
    print("    k = ceil((n+1)(1-alpha)); k <= n needs n >= 99, which is 1/(n+1) <= alpha;")
    print("    k <  n needs n >= 199, below which the threshold is the calibration maximum")
    nb = H[H.label == "Benign"].groupby("device").size()
    ncal = (nb * 0.25).astype(int)
    print(f"  per device, {len(ncal)} devices: {(ncal >= 199).sum()} interior, "
          f"{((ncal >= 99) & (ncal < 199)).sum()} saturated, {(ncal < 99).sum()} uncertifiable")
    fam = nb.groupby(nb.index.str.replace(r"-\d+$", "", regex=True)).sum()
    fcal = (fam * 0.25).astype(int)
    dev = nb.index.to_series().str.replace(r"-\d+$", "", regex=True).value_counts()
    cert = sum(dev[f] for f in fcal.index if fcal[f] >= 99)
    print(f"  pooled by family, {len(fcal)} families: {(fcal >= 199).sum()} interior, "
          f"{((fcal >= 99) & (fcal < 199)).sum()} saturated, {(fcal < 99).sum()} uncertifiable "
          f"({cert} of {int(dev.sum())} devices certify)")


def check4_periodicity(H: pd.DataFrame) -> None:
    print("\n=== 4. which directional claims hold PER DEVICE? ===")
    print("    for a raw feature there is nothing to train, so leave-one-device-out is")
    print("    just the AUC on each device separately. Pooled mixes devices.")
    print(f"\n{'feature / class':<24}{'devices':>8}{'pooled':>8}{'mean':>8}"
          f"{'worst':>8}{'rho(n,AUC)':>12}  verdict")
    for feat, cls in [("ipt_cv", "BruteForce"), ("ipt_cv", "DDoS"),
                      ("ipt_cv", "Recon"), ("ipt_cv", "C2"),
                      ("gap_cv", "BruteForce"), ("gap_cv", "Recon")]:
        d = H[H[feat].notna() & H.label.isin(["Benign", cls])]
        rows = []
        for dev, g in d.groupby("device"):
            yy = (g.label == cls).astype(int)
            if yy.nunique() == 2:
                rows.append((int(yy.sum()), roc_auc_score(yy, g[feat])))
        if len(rows) < 2:
            print(f"{feat + ' / ' + cls:<24}{len(rows):>8}   untestable, <2 devices")
            continue
        yy = (d.label == cls).astype(int)
        pooled = roc_auc_score(yy, d[feat])
        aucs = [r[1] for r in rows]
        rho = spearmanr([r[0] for r in rows], aucs)[0]
        agree = (pooled - 0.5) * (np.mean(aucs) - 0.5) > 0
        verdict = ("holds per device" if agree and abs(np.mean(aucs) - 0.5) > 0.25
                   else "aggregates agree, weak" if agree
                   else "AGGREGATES DISAGREE IN SIGN, quote neither")
        print(f"{feat + ' / ' + cls:<24}{len(rows):>8}{pooled:>8.3f}{np.mean(aucs):>8.3f}"
              f"{min(aucs):>8.3f}{rho:>+12.3f}  {verdict}")


def check5_c2_ablation(H: pd.DataFrame) -> None:
    print("\n=== 5. is C2 detection a volume threshold in disguise? ===")
    c2d = sorted(H.loc[H.label == "C2", "device"].unique())
    d = H[H.device.isin(c2d) & H.label.isin(["C2", "Benign"])].copy()
    d["y"] = (d.label == "C2").astype(int)
    d["absent"] = d.ipt_cv.isna().astype(int)
    sets = [("everything (12)", ["pkts_out", "bytes_out", "syn_out", "flows_started",
                                 "n_dsts", "n_dports", "syn_share", "gap_mean_s",
                                 "gap_cv", "ipt_mean_s", "ipt_cv", "ipt_n"]),
            ("no direct volume (5)", ["n_dsts", "n_dports", "syn_share", "gap_cv", "ipt_cv"]),
            ("volume: pkts+bytes", ["pkts_out", "bytes_out"]),
            ("volume: all four", ["pkts_out", "bytes_out", "syn_out", "flows_started"]),
            ("ipt_cv alone", ["ipt_cv"]),
            ("absence indicator alone", ["absent"])]
    print(f"{'feature set':<24}{'pooled':>8}{'mean':>8}{'worst':>8}   per-fold sorted")
    logo = LeaveOneGroupOut()
    for name, cols in sets:
        aucs, yy, pp = [], [], []
        for tr, te in logo.split(d[cols], d.y, groups=d.device):
            if d.y.iloc[tr].nunique() < 2 or d.y.iloc[te].nunique() < 2:
                continue
            m = HistGradientBoostingClassifier(random_state=0).fit(d[cols].iloc[tr], d.y.iloc[tr])
            pr = m.predict_proba(d[cols].iloc[te])[:, 1]
            aucs.append(roc_auc_score(d.y.iloc[te], pr))
            yy.append(d.y.iloc[te].to_numpy())
            pp.append(pr)
        print(f"{name:<24}{roc_auc_score(np.concatenate(yy), np.concatenate(pp)):>8.3f}"
              f"{np.mean(aucs):>8.3f}{min(aucs):>8.3f}   "
              f"{' '.join(f'{a:.2f}' for a in sorted(aucs))}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=DEFAULT_HOSTS, help="directory of host parquet files")
    args = ap.parse_args()

    H = load(args.out)
    print(f"{len(H):,} host windows, {H.device.nunique()} devices, "
          f"{int((H.label == 'Benign').sum()):,} benign\n")
    check0_encoding(H)
    fpr = check1_calibration(H)
    check2_overlap(H, fpr)
    check3_floors(H)
    check4_periodicity(H)
    check5_c2_ablation(H)
    print("\nall assertions passed")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
