"""Rungs 4 and 5 (and rung 3, for reference) under the ART attacks of scripts/30.

The fusion rules are exactly those of scripts/27 (rung 4: conformal p-values, fixed
3-outcome rule) and scripts/28 (rung 5: logistic regression on -log10 p, trained on clean
windows plus faked-view windows with A or C faked). Nothing is retrained on adversarial
examples (decided 2026-11-19: attack only). What changes is the test input: for each
attack, the attacked views' window scores of the held-out fold are replaced by those
scripts/30 computed from the adversarial flows, tokens or host features.

PATTERNS. A pattern names the views the attacker edits; the others stay clean. The views
read disjoint inputs, so a pattern is the union of single-view attacks. As in rung 5's
design, A and C alone are patterns rung 5 trained on (as substitutions, not as ART
examples), and B and every multi-view pattern are held out.

CALIBRATION is untouched: p-values rank against the clean validation windows, the max or
mean choice per flow view is rung 4's, and rung 5's rule and threshold are fitted on the
clean validation windows. The script first re-runs all three rules with no attack and
stops unless the confusion counts equal the stored gotham_rung3_firstplan.json,
gotham_rung4.json and gotham_rung5.json for the first plan's models, run by run.

Every attack here is feature-space (START-HERE section 5.2 is the realizable version).

Writes artifacts/reports/gotham_art_rung45.{json,md}.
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


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


r5 = _load("rung5", "28_gotham_rung5.py")
r4, c26, f25, r1 = r5.r4, r5.c26, r5.f25, r5.r1
v30 = _load("art_views", "30_gotham_art_views.py")
from acre.evaluate import threshold_for_fpr  # noqa: E402

FAM = "first"
A_KEY, C_KEY = f25.FIRST_PLAN[FAM]
B_KEY = f25.B_KEY[FAM]
PATTERNS = ("A", "C", "B", "AB", "AC", "BC", "ABC")
TRAINED = ("A", "C")
EPS = 0.1                                       # A and C, and B's main reading
RULES = ("rung3", "rung4", "rung5")
CELL_DIR = v30.OUT_DIR


def scenarios():
    """(name, attack, eps of B, reading of B). DeepFool has no view C attack."""
    out = []
    for a in ("fgsm", "bim", "pgd"):
        for e in v30.CFG["views"]["b"]["eps"]:
            for reading in ("feature", "projected"):
                out.append((f"{a}|B eps {e:g}|{reading}", a, float(e), reading))
    for reading in ("feature", "projected"):
        out.append((f"deepfool|{reading}", "deepfool", None, reading))
    return out


def overrides(fold, seed, attack, eps_b, reading):
    """{view: {key: (window index, values)}} from scripts/30's cells, or None if missing."""
    o = {}
    for view, eps in (("A", None if attack == "deepfool" else EPS), ("B", eps_b), ("C", EPS)):
        if view == "C" and attack == "deepfool":
            continue
        path = v30.cell_path(fold, seed, view.lower(), attack, eps)
        if not os.path.exists(path):
            return None
        c = np.load(path)
        if view == "A":
            o["A"] = {f"{A_KEY}_max": (c["wins"], c["max"]), f"{A_KEY}_mean": (c["wins"], c["mean"])}
        elif view == "B":
            pre = "" if reading == "feature" else "proj_"
            o["B"] = {f"{B_KEY}_max": (c["wins"], c[pre + "max"]),
                      f"{B_KEY}_mean": (c["wins"], c[pre + "mean"])}
        else:
            o["C"] = {C_KEY: (np.arange(len(c["score"])), c["score"])}
    return o


def apply(z, ov, pattern, test_mask):
    out = dict(z)
    for v in pattern:
        for key, (w, vals) in ov[v].items():
            if v == "C":                                    # a full vector: take the test fold only
                w, vals = np.flatnonzero(test_mask), vals[test_mask]
            assert test_mask[w].all(), f"attack on view {v} touched a window outside the test fold"
            arr = out[key].copy()
            arr[w] = vals
            out[key] = arr
    return out


class Rules:
    """The three fusion rules of one run, fitted on the clean outputs, applicable to any z."""

    def __init__(self, z, W, fold, seed):
        y_all = W["y"].to_numpy("int64")
        va = ((W.fold != fold) & W.late).to_numpy()
        self.te = np.flatnonzero((W.fold == fold).to_numpy())
        rng = np.random.default_rng(7000 + 10 * fold + seed)     # rung 4's and 5's split
        vb = np.flatnonzero(va & (y_all == 0))
        rng.shuffle(vb)
        sel, self.cal = vb[: len(vb) // 2], vb[len(vb) // 2:]
        vatt = np.flatnonzero(va & (y_all == 1))
        self.chosen = {}
        for v, key in (("A", A_KEY), ("B", B_KEY)):
            best = None
            for agg in ("max", "mean"):
                s = np.nan_to_num(z[f"{key}_{agg}"], nan=-1.0)
                auc = roc_auc_score(np.r_[np.ones(len(vatt)), np.zeros(len(sel))], np.r_[s[vatt], s[sel]])
                if best is None or auc > best[0]:
                    best = (auc, agg)
            self.chosen[v] = best[1]
        self.cal_scores = {v: s[self.cal] for v, s in self.scores(z).items()}
        # rung 5, exactly as scripts/28: clean + A-faked + C-faked validation windows
        Zp = -np.log10(self.pvalues(z))
        trng = np.random.default_rng(50_000 + 10 * fold + seed)
        donors = {p: trng.choice(sel, size=len(vatt)) for p in r5.TRAIN_PATTERNS}
        Xc = np.vstack([Zp[sel], Zp[vatt]])
        yc = np.r_[np.zeros(len(sel)), np.ones(len(vatt))].astype(int)
        cols = {"A": [0], "B": [1], "C": [2]}
        Xf = np.vstack([Xc] + [r5.fake(Zp, vatt, donors[p], cols[p]) for p in r5.TRAIN_PATTERNS])
        yf = np.r_[yc, np.ones(len(vatt) * len(r5.TRAIN_PATTERNS))].astype(int)
        self.lr5, self.thr5 = r5.fit_rule(Xf, yf, seed)
        # rung 3, exactly as scripts/26 evaluate(): logistic regression on the raw scores
        Z3 = f25.meta_features(z, A_KEY, C_KEY, B_KEY)[0][va]
        y3 = y_all[va]
        lr = LogisticRegression(C=1.0, class_weight="balanced", max_iter=5000)
        cf = cross_val_predict(lr, Z3, y3, cv=StratifiedKFold(5, shuffle=True, random_state=seed),
                               method="predict_proba")[:, 1]
        self.lr3, self.thr3 = lr.fit(Z3, y3), threshold_for_fpr(cf[y3 == 0], r1.BUDGET)

    def scores(self, z):
        s = {v: np.nan_to_num(z[f"{key}_{self.chosen[v]}"], nan=-1.0)
             for v, key in (("A", A_KEY), ("B", B_KEY))}
        s["C"] = z[C_KEY].astype("float64")
        return s

    def pvalues(self, z):
        s = self.scores(z)
        cal = getattr(self, "cal_scores", None) or {v: s[v][self.cal] for v in "ABC"}
        return np.column_stack([r4.p_values(cal[v], s[v]) for v in "ABC"])

    def predict(self, z, te=None):
        """Test-window verdicts: rung 3 and 5 as 0/1, rung 4 as 0 pass / 1 alert / 2 evasion.
        ``z`` may cover a different window set than the one the rules were fitted on (a
        realizable attack adds and removes windows, scripts/33); ``te`` then names its
        test windows. Every rule stays as fitted on the clean outputs."""
        te = self.te if te is None else np.asarray(te)
        P = self.pvalues(z)[te]
        Z3 = f25.meta_features(z, A_KEY, C_KEY, B_KEY)[0][te]
        return {"rung3": (self.lr3.predict_proba(Z3)[:, 1] >= self.thr3).astype(int),
                "rung4": r4.decide(P[:, 0], P[:, 1], P[:, 2]),
                "rung5": (self.lr5.predict_proba(-np.log10(P))[:, 1] >= self.thr5).astype(int)}


def main() -> int:
    W = pd.read_parquet(os.path.join(c26.OUT, "windows_rung1.parquet"), columns=["y", "label", "fold", "late"])
    y_all, lab_all = W["y"].to_numpy("int64"), W["label"].to_numpy()
    stored = {name: {(r["fold"], r["seed"]): r for r in json.load(
        open(os.path.join(r1.REPORTS, f), encoding="utf-8"))[FAM]}
        for name, f in (("rung3", "gotham_rung3_firstplan.json"), ("rung4", "gotham_rung4.json"),
                        ("rung5", "gotham_rung5.json"))}
    pick = {"rung3": lambda r: r["meta"], "rung4": lambda r: r["pooled"]["metrics"],
            "rung5": lambda r: r["p_faked"]["metrics"]}
    runs, missing = [], set()
    for path in sorted(glob.glob(os.path.join(r4.VIEWS_DIR, "fold*_seed[0-9]*.npz"))):
        if not os.path.basename(path)[:-4].split("_seed")[1].isdigit():
            continue
        fold, seed = (int(s) for s in os.path.basename(path)[4:-4].split("_seed"))
        z = dict(np.load(path))
        R = Rules(z, W, fold, seed)
        te = R.te
        test_mask = (W.fold == fold).to_numpy()
        yte, lte = y_all[te], lab_all[te]
        att = yte == 1
        clean = R.predict(z)
        # reproduction gate: the clean verdicts must be scripts/26, 27 and 28's, count for count
        for rule in RULES:
            got = r1.summarise(yte, (clean[rule] > 0).astype(int), lte)
            want = pick[rule](stored[rule][(fold, seed)])
            if any(got[k] != want[k] for k in ("tp", "fp", "fn", "tn")):
                raise AssertionError(f"fold {fold} seed {seed} {rule}: clean counts "
                                     f"{[got[k] for k in ('tp','fp','fn','tn')]} differ from the stored "
                                     f"{[want[k] for k in ('tp','fp','fn','tn')]}")
        rec = {"fold": fold, "seed": seed, "chosen": R.chosen, "n_attack": int(att.sum()),
               "n_benign": int((~att).sum()), "clean": {}, "attacks": {}}
        for rule in RULES:
            o = clean[rule]
            rec["clean"][rule] = {"tp": int((o[att] > 0).sum()), "fp": int((o[~att] > 0).sum()),
                                  **({"evasion": int((o[att] == 2).sum())} if rule == "rung4" else {})}
        for name, attack, eps_b, reading in scenarios():
            ov = overrides(fold, seed, attack, eps_b, reading)
            if ov is None:
                missing.add(name)
                continue
            rec["attacks"][name] = {}
            for p in PATTERNS:
                if not set(p) <= set(ov):
                    continue
                o = R.predict(apply(z, ov, p, test_mask))
                rec["attacks"][name][p] = {
                    rule: {"tp": int((o[rule][att] > 0).sum()), "fp": int((o[rule][~att] > 0).sum()),
                           **({"evasion": int((o[rule][att] == 2).sum()),
                               "pass": int((o[rule][att] == 0).sum())} if rule == "rung4" else {}),
                           **{f"tp_{a}": int((o[rule][att & (lte == a)] > 0).sum()) for a in r1.ATTACKS}}
                    for rule in RULES}
        rec["n_class"] = {a: int((att & (lte == a)).sum()) for a in r1.ATTACKS}
        rec["probe"] = {p: {"rung4": stored["rung5"][(fold, seed)]["rung4"]["probe"][p]["recall"],
                            "rung5": stored["rung5"][(fold, seed)]["p_faked"]["probe"][p]["recall"]}
                        for p in r5.TEST_PATTERNS}
        runs.append(rec)
        print(f"fold {fold} seed {seed:>4}: clean verdicts reproduce rungs 3, 4 and 5; "
              f"{len(rec['attacks'])} attack scenarios", flush=True)
    if missing:
        print(f"scenarios without every cell yet (skipped where missing): {sorted(missing)}")

    cells = [json.loads(str(np.load(p)["meta"])) for p in sorted(glob.glob(os.path.join(CELL_DIR, "*.npz")))]
    md = report(runs, cells)
    json.dump({"runs": runs, "cells": cells}, open(os.path.join(r1.REPORTS, "gotham_art_rung45.json"), "w",
                                                   encoding="utf-8"), indent=1)
    open(os.path.join(r1.REPORTS, "gotham_art_rung45.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n".join(md))
    return 0


# ------------------------------------------------------------------------ report
def pooled(runs, get, n_key="n_attack"):
    """100 x pooled share over folds, mean over seeds; and the worst fold (mean over seeds)."""
    seeds, folds = sorted({r["seed"] for r in runs}), sorted({r["fold"] for r in runs})
    rows = [r for r in runs if get(r) is not None]
    if len(rows) < len(runs):
        return np.nan, np.nan
    by_seed = [100 * sum(get(r) for r in rows if r["seed"] == s) / sum(r[n_key] for r in rows if r["seed"] == s)
               for s in seeds]
    by_fold = [100 * np.mean([get(r) / r[n_key] for r in rows if r["fold"] == f]) for f in folds]
    return float(np.mean(by_seed)), float(min(by_fold))


def report(runs, cells):
    def at(name, p, rule, k="tp"):
        return lambda r: r["attacks"].get(name, {}).get(p, {}).get(rule, {}).get(k)

    md = ["# Gotham: rungs 4 and 5 under ART attacks (first plan's view models)", "",
          "Feature-space adversarial examples from ART (FGSM, BIM, PGD, DeepFool; settings of "
          "config/attacks_gotham.yaml) against the saved view models of scripts/29, scored by the "
          "unchanged fusion rules of rungs 3, 4 and 5. Recall is on the held-out fold's attack "
          "windows, pooled over 4 folds, mean of 3 seeds; 'worst' is the worst fold.", "",
          "**What these are.** Untargeted L-inf attacks on each view model's own input, not adaptive to "
          "the fusion rule. View A is a transfer attack (crafted on an MLP surrogate distilled from the "
          "LightGBM, replayed on the LightGBM); views B and C are white-box. Nothing checks that a real "
          "flow could produce the edited features: these bound a feature-space attacker and are not "
          "realizable attacks. View B's 'projected' reading rounds to valid packet tokens, which makes "
          "each token valid, not the flow.", "",
          "**Reproduction check passed:** with no attack, every run's rung 3, 4 and 5 confusion counts "
          "equal the stored gotham_rung3_firstplan.json, gotham_rung4.json and gotham_rung5.json.", ""]

    # view-level effect
    rows = []
    for c in cells:
        m = c["metrics"]
        row = {"view": c["view"].upper(), "attack": c["attack"], "eps": c["eps"], "fold": c["fold"], "seed": c["seed"]}
        if c["view"] == "a":
            row.update(clean=m["lgbm_detect_clean"], adv=m["lgbm_detect_adv"], surrogate_adv=m["surrogate_detect_adv"])
        elif c["view"] == "b":
            row.update(clean=m["detect_clean"], adv=m["detect_feature"], projected_adv=m["detect_projected"])
        else:
            row.update(clean=m["detect_clean"], adv=m["detect_adv"],
                       benign_flag_change=m["benign_flagged_adv"] - m["benign_flagged_clean"])
        rows.append(row)
    V = pd.DataFrame(rows)
    if len(V):
        g = V.groupby(["view", "attack", "eps"], dropna=False).mean(numeric_only=True).drop(columns=["fold", "seed"])
        md += ["## Each view model on its own", "",
               "Share of the attacker's flows (A, B; weighted by how many flow rows share an input) or "
               "attack windows (C) the view model still calls attack at 0.5, before and after the attack, "
               "mean over folds and seeds. For A, 'surrogate_adv' is the surrogate the examples were "
               "crafted on and 'adv' the LightGBM they transfer to. For C, 'benign_flag_change' is the "
               "change in benign test windows flagged, a side effect of the graph passing messages:", "",
               (100 * g).round(2).to_markdown(), ""]

    for title, names in (
            ("## Rungs under attack, eps 0.1 on every view (view B feature-space)",
             [f"{a}|B eps 0.1|feature" for a in ("fgsm", "bim", "pgd")]),
            ("## The same, view B projected to valid tokens",
             [f"{a}|B eps 0.1|projected" for a in ("fgsm", "bim", "pgd")]),
            ("## DeepFool (minimal perturbation, no budget; views A and B only)",
             ["deepfool|feature", "deepfool|projected"])):
        rows = []
        for name in names:
            for p in PATTERNS:
                if not any(p in r["attacks"].get(name, {}) for r in runs):
                    continue
                row = {"attack": name.split("|")[0] + ("" if "feature" in name else ", B projected"),
                       "views attacked": p, "rung 5 saw it": "trained" if p in TRAINED else "held out"}
                for rule in RULES:
                    row[rule], w = pooled(runs, at(name, p, rule))
                    if rule != "rung3":
                        row[f"{rule} worst"] = w
                row["rung4 'suspected evasion'"] = pooled(runs, at(name, p, "rung4", "evasion"))[0]
                if p in r5.TEST_PATTERNS:
                    for rule in ("rung4", "rung5"):
                        row[f"probe {rule}"] = 100 * np.mean([r["probe"][p][rule] for r in runs])
                rows.append(row)
        if rows:
            md += [title, "", pd.DataFrame(rows).round(2).to_markdown(index=False), ""]
    clean = {rule: pooled(runs, lambda r, rule=rule: r["clean"][rule]["tp"]) for rule in RULES}
    md += ["Clean recall for comparison: " + ", ".join(f"{k} {v[0]:.2f}% (worst {v[1]:.2f}%)"
                                                       for k, v in clean.items()) + ". "
           "'probe' columns are the substitution probe of scripts/28 on the same windows.", ""]

    # B's eps sweep
    rows = []
    for a in ("fgsm", "bim", "pgd"):
        for e in v30.CFG["views"]["b"]["eps"]:
            for reading in ("feature", "projected"):
                name = f"{a}|B eps {e:g}|{reading}"
                for p in ("B", "ABC"):
                    row = {"attack": a, "B eps": e, "B reading": reading, "views attacked": p}
                    for rule in ("rung4", "rung5"):
                        row[rule] = pooled(runs, at(name, p, rule))[0]
                    rows.append(row)
    md += ["## View B's budget", "",
           "Rounding to valid tokens undoes any change below 0.5 to a 0/1 channel (direction, flag "
           "bits), so the projected reading only moves the size bin until eps reaches 0.5. In 'ABC', "
           "A and C stay at eps 0.1:", "", pd.DataFrame(rows).round(2).to_markdown(index=False), ""]

    # false alarms under attack
    rows = []
    for name in [f"{a}|B eps 0.1|feature" for a in ("fgsm", "bim", "pgd")]:
        row = {"attack": name.split("|")[0]}
        for rule in RULES:
            row[f"{rule} clean"] = pooled(runs, lambda r, rule=rule: r["clean"][rule]["fp"], "n_benign")[0]
            row[f"{rule} under ABC"] = pooled(runs, at(name, "ABC", rule, "fp"), "n_benign")[0]
        rows.append(row)
    md += ["## False alarms on benign test windows", "",
           "The attacker edits only its own flows and windows, but a benign window can share a flow with an "
           "attacker (the responder's side) and view C's graph passes messages between neighbours:", "",
           pd.DataFrame(rows).round(3).to_markdown(index=False), ""]

    # per class, PGD on every view
    name = "pgd|B eps 0.1|feature"
    rows = []
    for a in r1.ATTACKS:
        row = {"class": a, "windows": sum(r["n_class"][a] for r in runs) // len({r["seed"] for r in runs})}
        n = [r["n_class"][a] for r in runs]
        for p in ("A", "B", "C", "ABC"):
            for rule in ("rung4", "rung5"):
                vals = [r["attacks"].get(name, {}).get(p, {}).get(rule, {}).get(f"tp_{a}") for r in runs]
                row[f"{rule}, {p}"] = (100 * sum(vals) / max(1, sum(n))) if None not in vals else np.nan
        rows.append(row)
    md += ["## Per attack class, PGD", "",
           "Pooled over folds and seeds (C2 and ToolTransfer rest on few windows):", "",
           pd.DataFrame(rows).round(2).to_markdown(index=False), ""]
    return md


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
