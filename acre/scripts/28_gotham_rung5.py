"""Ladder rung 5 on Gotham: a learned rule over calibrated p-values.

Rung 4 to rung 5 changes the fusion rule from fixed to learned, keeping rung 4's
inputs: each view's conformal p-value against benign calibration windows. The
meta-learner is a logistic regression on -log10(p) of the three views. The view
outputs are those of scripts/26 and the p-values those of scripts/27, so nothing
upstream is retrained.

WHAT THE RULE IS TRAINED ON (decided by the project owner, 2026-11-16): clean traffic
plus FAKED-VIEW windows. A faked-view window is a real attack window in which one
view's input to the rule has been replaced by a benign window's, the substitution the
earlier rungs used only as a probe. It tells the rule that an attacker can make a
view look benign. To keep the test honest:

  trained on   view A faked, view C faked (one view at a time)
  held out     view B faked, and every two-view pattern: A+B, A+C, B+C

and all test windows come from devices the rule never saw. The faked windows are
idealised, perfect mimicry in a view with nothing checking the attack still works,
so results on them bound a view-limited attacker and are not realizable attacks.

A two-by-two is run so each effect can be read on its own:

                          trained on clean      trained on clean + faked
  rule on raw scores      rung 3 (scripts/26)   'scores + faked'
  rule on p-values        'rung 5, clean'       RUNG 5

and rung 4's fixed rule is scored on exactly the same test windows and the same
substitutions, including the patterns rung 5 never trained on.

Rows are kept apart: p-values are calibrated on one half of the validation benign
windows (as in rung 4), the rules are fitted on the other half plus the validation
attack windows, and thresholds for the 1% budget come from cross-fitted scores.

Writes artifacts/reports/gotham_rung5.{json,md}.
"""
from __future__ import annotations

import glob
import importlib.util
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("rung4", os.path.join(HERE, "27_gotham_rung4.py"))
r4 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(r4)
c26, f25, r1 = r4.c26, r4.f25, r4.r1
from acre.evaluate import threshold_for_fpr  # noqa: E402

BUDGET = r1.BUDGET
TRAIN_PATTERNS = ("A", "C")
TEST_PATTERNS = ("A", "C", "B", "AB", "AC", "BC")
METHODS = ("scores_clean", "scores_faked", "rung4", "p_clean", "p_faked", "p_faked_tree")
TITLES = {"scores_clean": "Rung 3: learned on raw scores, clean training",
          "scores_faked": "raw scores, clean + faked training",
          "rung4": "Rung 4: fixed conformal rule",
          "p_clean": "learned on p-values, clean training",
          "p_faked": "RUNG 5: learned on p-values, clean + faked training",
          "p_faked_tree": "rung 5 with a boosted-tree rule in place of the linear one"}


def fake(Z, rows, donors, cols):
    """Rows of Z in which `cols` are taken from the donor rows."""
    X = Z[rows].copy()
    X[:, cols] = Z[donors][:, cols]
    return X


def fit_rule(X, y, seed, tree=False):
    """The rule and its 1% threshold. The linear rule adds the views' evidence, so it
    cannot say 'any one view is enough'; the tree variant is there to show how much of
    rung 5's result is that limit and how much is learning from faked views at all."""
    from sklearn.ensemble import HistGradientBoostingClassifier
    lr = (HistGradientBoostingClassifier(class_weight="balanced", random_state=seed, max_depth=3)
          if tree else LogisticRegression(C=1.0, class_weight="balanced", max_iter=5000))
    cv = StratifiedKFold(5, shuffle=True, random_state=seed)
    cf = cross_val_predict(lr, X, y, cv=cv, method="predict_proba")[:, 1]
    lr.fit(X, y)
    return lr, threshold_for_fpr(cf[y == 0], BUDGET)


def main() -> int:
    W = pd.read_parquet(os.path.join(c26.OUT, "windows_rung1.parquet"),
                        columns=["y", "label", "fold", "late"])
    y_all, lab_all = W["y"].to_numpy("int64"), W["label"].to_numpy()
    res = {fam: [] for fam in r4.FAMS}

    for path in sorted(glob.glob(os.path.join(r4.VIEWS_DIR, "fold*_seed[0-9]*.npz"))):
        if not os.path.basename(path)[:-4].split("_seed")[1].isdigit():
            continue                                   # a single view's partial output
        fold, seed = (int(s) for s in os.path.basename(path)[4:-4].split("_seed"))
        z = dict(np.load(path))
        va = ((W.fold != fold) & W.late).to_numpy()
        te = np.flatnonzero((W.fold == fold).to_numpy())
        # the same split of validation benign windows as rung 4, so the p-values are rung 4's
        rng = np.random.default_rng(7000 + 10 * fold + seed)
        vb = np.flatnonzero(va & (y_all == 0))
        rng.shuffle(vb)
        sel, cal = vb[: len(vb) // 2], vb[len(vb) // 2:]
        vatt = np.flatnonzero(va & (y_all == 1))
        yte, lte = y_all[te], lab_all[te]
        att, ben = te[yte == 1], te[yte == 0]
        prng = np.random.default_rng(1000 * fold + seed)
        test_donors = {p: prng.choice(ben, size=len(att)) for p in TEST_PATTERNS}
        trng = np.random.default_rng(50_000 + 10 * fold + seed)
        train_donors = {p: trng.choice(sel, size=len(vatt)) for p in TRAIN_PATTERNS}

        for fam, (a_key, c_key) in r4.FAMS.items():
            # rung 4's scores and p-values, for every window
            b_key = f25.B_KEY.get(fam, "b")
            score = {}
            for v, key in (("A", a_key), ("B", b_key)):
                best = None
                for agg in ("max", "mean"):
                    s = np.nan_to_num(z[f"{key}_{agg}"], nan=-1.0)
                    auc = roc_auc_score(np.r_[np.ones(len(vatt)), np.zeros(len(sel))],
                                        np.r_[s[vatt], s[sel]])
                    if best is None or auc > best[0]:
                        best = (auc, s)
                score[v] = best[1]
            score["C"] = z[c_key].astype("float64")
            P = np.column_stack([r4.p_values(score[v][cal], score[v]) for v in "ABC"])
            Zp = -np.log10(P)
            Zs, gs = f25.meta_features(z, a_key, c_key, b_key)
            groups = {"p": {"A": [0], "B": [1], "C": [2]}, "s": gs}
            feats = {"p": Zp, "s": Zs}

            def cols(kind, pattern):
                return sum((groups[kind][v] for v in pattern), [])

            rules = {}
            for kind in ("s", "p"):
                Z = feats[kind]
                Xc = np.vstack([Z[sel], Z[vatt]])
                yc = np.r_[np.zeros(len(sel)), np.ones(len(vatt))].astype(int)
                rules[f"{'scores' if kind == 's' else 'p'}_clean"] = (kind, *fit_rule(Xc, yc, seed))
                Xf = np.vstack([Xc] + [fake(Z, vatt, train_donors[p], cols(kind, p))
                                       for p in TRAIN_PATTERNS])
                yf = np.r_[yc, np.ones(len(vatt) * len(TRAIN_PATTERNS))].astype(int)
                rules[f"{'scores' if kind == 's' else 'p'}_faked"] = (kind, *fit_rule(Xf, yf, seed))
                if kind == "p":
                    rules["p_faked_tree"] = (kind, *fit_rule(Xf, yf, seed, tree=True))

            rec = {"fold": fold, "seed": seed, "n_fit_attack": int(len(vatt)),
                   "coef": {m: {v: float(c) for v, c in zip("ABC", rules[m][1].coef_[0])}
                            for m in ("p_clean", "p_faked")}}
            for m in METHODS:
                if m == "rung4":
                    def detect(Pm):
                        return r4.decide(Pm[:, 0], Pm[:, 1], Pm[:, 2])
                    out = detect(P[te])
                    pred = (out > 0).astype(int)
                    probe = {}
                    for p in TEST_PATTERNS:
                        o = detect(fake(P, att, test_donors[p], cols("p", p)))
                        probe[p] = {"recall": float((o > 0).mean()), "evasion": float((o == 2).mean()),
                                    "C2": float((o[lab_all[att] == "C2"] > 0).mean())}
                    none = {"recall": float((out[yte == 1] > 0).mean()),
                            "evasion": float((out[yte == 1] == 2).mean())}
                else:
                    kind, lr, thr = rules[m]
                    Z = feats[kind]
                    pred = (lr.predict_proba(Z[te])[:, 1] >= thr).astype(int)
                    probe = {}
                    for p in TEST_PATTERNS:
                        hit = lr.predict_proba(fake(Z, att, test_donors[p], cols(kind, p)))[:, 1] >= thr
                        # the rung 4 reading of the same p-values names the pattern
                        Pf = fake(P, att, test_donors[p], cols("p", p))
                        named = (Pf[:, 2] <= r4.PER_VIEW) & (Pf[:, 0] > r4.PER_VIEW)
                        probe[p] = {"recall": float(hit.mean()), "evasion": float((hit & named).mean()),
                                    "C2": float(hit[lab_all[att] == "C2"].mean())}
                    hit0 = pred[yte == 1] == 1
                    named0 = (P[att][:, 2] <= r4.PER_VIEW) & (P[att][:, 0] > r4.PER_VIEW)
                    none = {"recall": float(hit0.mean()), "evasion": float((hit0 & named0).mean())}
                rec[m] = {"metrics": r1.summarise(yte, pred, lte), "none": none, "probe": probe}
            res[fam].append(rec)

    def pooled(runs, m):
        seeds = sorted({r["seed"] for r in runs})
        out = []
        for s in seeds:
            c = {k: sum(r[m]["metrics"][k] for r in runs if r["seed"] == s) for k in ("tp", "fp", "fn", "tn")}
            rc, fp = c["tp"] / (c["tp"] + c["fn"]), c["fp"] / (c["fp"] + c["tn"])
            out.append((100 * (rc + 1 - fp) / 2, 100 * fp))
        a = np.array(out)
        folds = sorted({r["fold"] for r in runs})
        by = [100 * np.mean([r[m]["metrics"]["balanced_accuracy"] for r in runs if r["fold"] == f]) for f in folds]
        fp = [100 * np.mean([r[m]["metrics"]["fpr"] for r in runs if r["fold"] == f]) for f in folds]
        return {"balanced_accuracy": a[:, 0].mean(), "fpr": a[:, 1].mean(), "worst_fold": min(by),
                "sd_over_seeds": a[:, 0].std(), "fpr_per_fold": " / ".join(f"{x:.2f}" for x in fp)}

    md = ["# Gotham, ladder rung 5: a learned rule over calibrated p-values", "",
          "View outputs from scripts/29 (the first plan's models) and scripts/26 (the earlier stand-ins), p-values from scripts/27 (pooled calibration). "
          "Rung 5 is trained on clean windows plus attack windows with view A or view C faked; "
          "view B faked and every two-view pattern are held out. Rung 4 and rung 3 are scored on "
          "the same test windows and substitutions. 1% budget, 4 device-held-out folds, 3 seeds, "
          "percentages. Faked-view rows bound a view-limited attacker; they are not realizable "
          "attacks.", "",
          "## One model swapped at a time", "",
          "From the stand-ins to the first plan's models, one view per row. Clean balanced "
          "accuracy and false-alarm rate, then recall on the three held-out two-view patterns:", ""]
    chain = []
    for fam in f25.SWAP_CHAIN:
        row = {"models": f25.FAMILY_TITLES[fam]}
        for m, t in (("rung4", "rung 4"), ("p_faked", "rung 5")):
            pm = pooled(res[fam], m)
            row[f"{t} bal. acc."], row[f"{t} FPR"] = pm["balanced_accuracy"], pm["fpr"]
            for p in ("AB", "AC", "BC"):
                row[f"{t} {p}"] = 100 * np.mean([r[m]["probe"][p]["recall"] for r in res[fam]])
        chain.append(row)
    md += [pd.DataFrame(chain).round(2).to_markdown(index=False), ""]
    for fam in r4.MAIN:
        runs = res[fam]
        md += [f"## Family '{fam}': {f25.FAMILY_TITLES[fam]}", "",
               "Clean traffic, pooled over the four folds, mean over seeds:", "",
               pd.DataFrame([{"rule": TITLES[m], **pooled(runs, m)} for m in METHODS]).round(2)
               .to_markdown(index=False), "",
               "Recall on attack windows, by which views were faked. A and C were in rung 5's "
               "training; B and the two-view patterns were not:", ""]
        rows = []
        for m in METHODS:
            row = {"rule": TITLES[m], "none": 100 * np.mean([r[m]["none"]["recall"] for r in runs])}
            for p in TEST_PATTERNS:
                row[p + (" (held out)" if p not in TRAIN_PATTERNS else "")] = \
                    100 * np.mean([r[m]["probe"][p]["recall"] for r in runs])
            rows.append(row)
        md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
               "The same for C2 alone, the class that depends most on the flow views:", ""]
        rows = []
        for m in METHODS:
            rows.append({"rule": TITLES[m], **{p: 100 * np.nanmean([r[m]["probe"][p]["C2"] for r in runs])
                                               for p in TEST_PATTERNS}})
        md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
               "Worst fold of the recall under each pattern, for rung 4 and rung 5:", ""]
        folds = sorted({r["fold"] for r in runs})
        rows = []
        for m in ("rung4", "p_faked", "p_faked_tree"):
            rows.append({"rule": TITLES[m], **{p: min(100 * np.mean([r[m]["probe"][p]["recall"] for r in runs
                                                                    if r["fold"] == f]) for f in folds)
                                               for p in TEST_PATTERNS}})
        md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
               "Share of attack windows both caught and named 'suspected evasion' (view C flags, "
               "view A passes, read off the same p-values):", ""]
        rows = []
        for m in ("rung4", "p_faked"):
            rows.append({"rule": TITLES[m], "none": 100 * np.mean([r[m]["none"]["evasion"] for r in runs]),
                         **{p: 100 * np.mean([r[m]["probe"][p]["evasion"] for r in runs]) for p in TEST_PATTERNS}})
        md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
               "Weights the rule puts on each view's -log10(p):", ""]
        co = []
        for m in ("p_clean", "p_faked"):
            d = pd.DataFrame([r["coef"][m] for r in runs])
            co.append({"rule": TITLES[m], **{f"{v} mean": d[v].mean() for v in "ABC"},
                       **{f"{v} sd": d[v].std() for v in "ABC"}})
        md += [pd.DataFrame(co).round(3).to_markdown(index=False), "",
               f"Attack windows available to fit each rule: median "
               f"{int(np.median([r['n_fit_attack'] for r in runs]))} per fold, plus two faked "
               "copies of each for the faked-view variants.", ""]
    json.dump(res, open(os.path.join(r1.REPORTS, "gotham_rung5.json"), "w", encoding="utf-8"), indent=1)
    open(os.path.join(r1.REPORTS, "gotham_rung5.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
