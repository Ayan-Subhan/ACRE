"""Rung 4 of the Gotham ladder as a standalone decision layer, for the web demo (web/server).

The same rule as scripts/27_gotham_rung4.py (pooled calibration) and the ``Rules`` class of
scripts/31_gotham_art_rung45.py, without their TensorFlow imports:

  1. each view gives one score per window: LightGBM on view A and the Transformer on view B
     (the max or the mean over the host's flows, whichever separates validation attacks from
     half of the validation benign windows better), the GNN on view C;
  2. a window's p-value in a view is the share of benign calibration windows (the other half)
     scoring at least as high;
  3. a view flags a window at p <= alpha / 3; any flag is an alert, and view C flagging while
     view A passes is a suspected evasion.

The rule is fitted on the clean outputs of one fold and seed and then applied, unchanged, to
any scores: the clean test windows or the windows of an attacked capture.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

ALPHA = 0.01
PER_VIEW = ALPHA / 3
PASS, ALERT, EVASION = 0, 1, 2
OUTCOMES = ("pass", "alert", "suspected evasion")
# the first plan's view models (scripts/29): LightGBM, Transformer, GNN
A_KEY, B_KEY, C_KEY = "a_lgbm", "b_tf", "c_gnn"


def p_values(cal: np.ndarray, s: np.ndarray) -> np.ndarray:
    """Conformal p-value of each score against benign calibration scores (scripts/27)."""
    cal = np.sort(cal)
    n_ge = len(cal) - np.searchsorted(cal, s, side="left")
    return (1.0 + n_ge) / (len(cal) + 1.0)


def decide(pA, pB, pC) -> np.ndarray:
    """0 pass, 1 alert, 2 suspected evasion (scripts/27)."""
    fA, fB, fC = pA <= PER_VIEW, pB <= PER_VIEW, pC <= PER_VIEW
    out = np.zeros(len(pA), dtype="int8")
    out[fA | fB | fC] = ALERT
    out[fC & ~fA] = EVASION
    return out


class Rung4:
    """Rung 4 fitted on one run's clean view outputs ``z`` (scripts/29 merged npz) and the
    window table ``W`` (columns y, fold, late)."""

    def __init__(self, z: dict, W: pd.DataFrame, fold: int, seed: int):
        y_all = W["y"].to_numpy("int64")
        va = ((W.fold != fold) & W.late).to_numpy()
        self.fold, self.seed = fold, seed
        self.te = np.flatnonzero((W.fold == fold).to_numpy())
        rng = np.random.default_rng(7000 + 10 * fold + seed)
        vb = np.flatnonzero(va & (y_all == 0))
        rng.shuffle(vb)
        sel, cal = vb[: len(vb) // 2], vb[len(vb) // 2:]
        vatt = np.flatnonzero(va & (y_all == 1))
        self.chosen = {}
        for v, key in (("A", A_KEY), ("B", B_KEY)):
            best = None
            for agg in ("max", "mean"):
                s = np.nan_to_num(z[f"{key}_{agg}"], nan=-1.0)
                auc = roc_auc_score(np.r_[np.ones(len(vatt)), np.zeros(len(sel))],
                                    np.r_[s[vatt], s[sel]])
                if best is None or auc > best[0]:
                    best = (auc, agg)
            self.chosen[v] = best[1]
        s = self.scores(z)
        self.cal = {v: np.sort(s[v][cal]) for v in "ABC"}
        self.n_cal = int(len(cal))

    def scores(self, z: dict) -> dict:
        """The three view scores of every window in ``z``, with the chosen readings."""
        s = {v: np.nan_to_num(np.asarray(z[f"{key}_{self.chosen[v]}"], "float64"), nan=-1.0)
             for v, key in (("A", A_KEY), ("B", B_KEY))}
        s["C"] = np.asarray(z[C_KEY], "float64")
        return s

    def decide_scores(self, sA, sB, sC):
        """Decisions and p-values for windows given their three view scores."""
        pA, pB, pC = (p_values(self.cal[v], np.asarray(x, "float64"))
                      for v, x in (("A", sA), ("B", sB), ("C", sC)))
        return decide(pA, pB, pC), pA, pB, pC

    def decide_z(self, z: dict, rows=None):
        """Decisions and p-values for the rows ``rows`` (default all) of an output dict ``z``."""
        s = self.scores(z)
        if rows is not None:
            s = {v: x[rows] for v, x in s.items()}
        return self.decide_scores(s["A"], s["B"], s["C"])


def metrics(y: np.ndarray, out: np.ndarray) -> dict:
    """Window counts and rates; detected means alert or suspected evasion."""
    y = np.asarray(y).astype(bool)
    det = np.asarray(out) > 0
    tp, fn = int((det & y).sum()), int((~det & y).sum())
    fp, tn = int((det & ~y).sum()), int((~det & ~y).sum())
    n = tp + fn + fp + tn
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "n": n,
            "accuracy": (tp + tn) / n if n else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "fpr": fp / (fp + tn) if fp + tn else None,
            "outcomes": {k: int((np.asarray(out) == i).sum()) for i, k in enumerate(OUTCOMES)}}
