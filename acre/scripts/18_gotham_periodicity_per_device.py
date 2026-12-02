"""Is gap_cv a scanner feature, or does it only look like one on pooled numbers?

The hypothesis from the other session: gap_cv and ipt_cv are two features sharing a name
stem and running in OPPOSITE directions. A scanner or brute-forcer opens connections on a
timer, so its flow starts are MORE evenly spaced than benign and gap_cv runs low. A beacon
opens one connection and sends inside it, so its regularity lives in packet arrivals and
ipt_cv runs high.

Their pooled single-feature figures support it, roughly 0.69 and 0.71 with the sign
reversed. They then declined to lean on them, for a good reason: on the same pooled basis
gap_cv separates C2 from benign at 0.678, which looks like signal and is not, because the
same feature scores 0.195 under leave-one-device-out. Pooled numbers on this feature have
already been wrong once, so the hypothesis gets run the same way the C2 claim was.

AUC is reported raw, with attack as the positive class and gap_cv as the score, so a value
BELOW 0.5 means the attack class has the lower coefficient of variation. That shows the
claimed sign reversal directly instead of hiding it behind an absolute value.

Only windows where the feature is measurable are used, and the device count is reported,
because leave-one-device-out on three devices is not the same evidence as on eight.
"""
from __future__ import annotations

import glob
import os
import sys
import warnings

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import LeaveOneGroupOut

warnings.filterwarnings("ignore")

HOSTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "data", "processed", "gotham", "hosts")
CLASSES = ["BruteForce", "Recon", "DDoS", "C2", "ToolTransfer"]


def single_feature_lodo(frame: pd.DataFrame, feature: str) -> tuple:
    """Pooled and per-fold AUC for ONE feature, which needs no model.

    A single feature is its own score, so there is nothing to fit and leave-one-device-out
    reduces to evaluating each device separately. That matters: it removes the classifier
    as an explanation for any difference between this and the pooled figure, leaving only
    the thing being tested, whether the relationship holds on a device not used to find it.
    """
    y = frame["is_attack"].to_numpy()
    s = frame[feature].to_numpy(dtype="float64")
    groups = frame["device"].to_numpy()
    per_fold = []
    for _, test in LeaveOneGroupOut().split(s, y, groups):
        if len(np.unique(y[test])) > 1:
            per_fold.append(float(roc_auc_score(y[test], s[test])))
    pooled = float(roc_auc_score(y, s)) if len(np.unique(y)) > 1 else float("nan")
    return pooled, per_fold


def main() -> int:
    hosts = pd.concat([pd.read_parquet(p)
                       for p in glob.glob(os.path.join(HOSTS, "*.parquet"))],
                      ignore_index=True)

    print("AUC with attack as the positive class and the feature as the score.")
    print("Below 0.500 means the ATTACK class has the LOWER value.\n")
    for feature in ("gap_cv", "ipt_cv"):
        print(f"=== {feature}, measurable windows only ===")
        print(f"  {'class':<14}{'devices':>8}{'attack':>8}{'benign':>8}"
              f"{'pooled':>9}{'mean':>8}{'worst':>8}{'best':>7}")
        for label in CLASSES:
            sub = hosts[hosts["label"].isin([label, "Benign"])
                        & hosts[feature].notna()].copy()
            sub["is_attack"] = (sub["label"] == label).astype(int)
            # A device contributes a fold only if it holds both classes with the feature
            # measurable, which is a much stronger requirement than holding the class.
            usable = [d for d, g in sub.groupby("device")
                      if g["is_attack"].nunique() > 1]
            sub = sub[sub["device"].isin(usable)]
            n_att = int(sub["is_attack"].sum())
            if len(usable) < 2 or n_att < 10:
                print(f"  {label:<14}{len(usable):>8}{n_att:>8}"
                      f"{len(sub)-n_att:>8}      too few to test")
                continue
            pooled, folds = single_feature_lodo(sub, feature)
            print(f"  {label:<14}{len(usable):>8}{n_att:>8}{len(sub)-n_att:>8}"
                  f"{pooled:>9.3f}{np.mean(folds):>8.3f}"
                  f"{min(folds):>8.3f}{max(folds):>7.3f}")
        print()

    print("=== medians on measurable windows, for the direction claim ===")
    print(f"  {'class':<14}{'gap_cv':>10}{'ipt_cv':>10}")
    for label in ["Benign"] + CLASSES:
        row = hosts[hosts["label"] == label]
        g = row.loc[row["gap_cv"].notna(), "gap_cv"]
        i = row.loc[row["ipt_cv"].notna(), "ipt_cv"]
        print(f"  {label:<14}"
              f"{(g.median() if len(g) else float('nan')):>10.3f}"
              f"{(i.median() if len(i) else float('nan')):>10.3f}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
