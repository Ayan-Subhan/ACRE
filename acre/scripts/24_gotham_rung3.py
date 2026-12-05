"""Ladder rung 3 on Gotham: three cost-split views, a learned fusion rule.

Rung 2 to rung 3 changes what each base model is allowed to read. In rung 2 three
models read one shared vector. Here the same 56 columns are split by what an attacker
has to pay to change them, one model per view, and the same logistic-regression
meta-learner fuses the three outputs:

  view A  flow statistics            cheap to change     the 25 fa_ columns
  view B  packet-sequence summary    medium              the 17 fb_ columns
  view C  host behaviour over 60 s   expensive           the 11 host-window columns

This is the window-level form of the split: views A and B are summaries of the flows
a host started in the window, not yet per-flow models on the raw flow rows and token
sequences. It isolates the split itself, on exactly the rows, folds and budget of
rungs 1 and 2. The per-flow form is the next step inside this rung.

Two model families, so that the split is never confounded with the model:

  --family mlp   the MLP of config/models.yaml on each view, data-sized schedule.
                 Compare with rung 2, whose meta-learner leaned on the MLP anyway.
  --family hgb   histogram gradient boosting on each view (scikit-learn's
                 implementation of the LightGBM algorithm; LightGBM itself is not
                 installed here). Compare with one boosted model on the shared vector.

In both families a 'shared' model, the same family on all 56 columns, is trained
beside the views. It is the like-for-like comparator and it is what the probe needs.

THE PROBE. An attacker who controls one view is simulated by replacing that view's
columns, on every attack window in the test set, with the same columns from a random
BENIGN test window (one with the same flow presence, so the row stays consistent).
That is perfect mimicry in one view and nothing else changed: an upper bound on what
a view-limited attacker could do, not a realizable attack, since nothing checks that
the traffic would still work. It asks one question: when one view is made to look
benign, how much detection survives in the shared model and in the split one?

Writes artifacts/reports/gotham_rung3_<family>.{json,md}.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_predict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
_spec = importlib.util.spec_from_file_location("rung1", os.path.join(HERE, "22_gotham_rung1.py"))
r1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(r1)

from acre.evaluate import threshold_for_fpr  # noqa: E402

BUDGET = r1.BUDGET
VIEWS = ("A", "B", "C")
PROBES = ("A", "B", "AB", "C")
SCHED = {"batch_size": 64, "epochs": 200, "patience": 15}


def logits(cols) -> np.ndarray:
    P = np.clip(np.column_stack(cols).astype("float64"), 1e-6, 1 - 1e-6)
    return np.log(P / (1 - P))


class Hgb:
    """NaN is read natively, so absence needs no indicator column."""
    def __init__(self, cols, seed):
        self.cols = cols
        self.m = HistGradientBoostingClassifier(class_weight="balanced", random_state=seed)

    def fit(self, X, y, Xva, yva):
        self.m.fit(X[:, self.cols], y)
        return self

    def predict(self, X):
        return self.m.predict_proba(X[:, self.cols])[:, 1]


class Mlp:
    """The config MLP on one view, scaled as in rung 1, trained on the data-sized schedule."""
    def __init__(self, cols, seed, log_cols, cfg):
        self.cols, self.seed, self.log_cols, self.cfg = cols, seed, log_cols[cols], cfg

    def _scale_fit(self, X):
        T, _ = r1.scale(X[:, self.cols], [], self.log_cols)
        self._train = X[:, self.cols]
        return T

    def _scale(self, X):
        return r1.scale(self._train, [X[:, self.cols]], self.log_cols)[1][0]

    def fit(self, X, y, Xva, yva):
        from tensorflow import keras
        from acre.models.base import compile_model, set_seeds
        Xtr, Xv = self._scale_fit(X), None
        Xv = self._scale(Xva)
        set_seeds(self.seed)
        self.m = r1.BUILDERS["mlp"](n_features=len(self.cols), **self.cfg["models"]["mlp"])
        compile_model(self.m, "adam", 1e-3)
        cb = [keras.callbacks.EarlyStopping(monitor="val_loss", patience=SCHED["patience"],
                                            restore_best_weights=True),
              keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5,
                                                patience=SCHED["patience"] // 2, min_lr=1e-5)]
        cw = {0: len(y) / (2 * (y == 0).sum()), 1: len(y) / (2 * (y == 1).sum())}
        to1h = lambda v: keras.utils.to_categorical(v, 2).astype("float32")  # noqa: E731
        self.m.fit(Xtr, to1h(y), validation_data=(Xv, to1h(yva)), epochs=SCHED["epochs"],
                   batch_size=SCHED["batch_size"], callbacks=cb, class_weight=cw, verbose=0)
        return self

    def predict(self, X):
        # float64, not the network's float32: a threshold set one ulp above a tied score
        # rounds back onto the tie when compared with a float32 array, and every tied
        # row is then flagged. With most windows sharing one output, that was 76% of them.
        return self.m.predict(self._scale(X), batch_size=4096, verbose=0)[:, 1].astype("float64")


def substitute(X, attack_rows, benign_rows, cols, presence, rng):
    """Copy of X in which each attack row takes `cols` from a random benign row with the
    same flow presence."""
    Xs = X.copy()
    for p in (0.0, 1.0):
        a = attack_rows[presence[attack_rows] == p]
        d = benign_rows[presence[benign_rows] == p]
        if len(a) and len(d):
            Xs[np.ix_(a, cols)] = X[np.ix_(rng.choice(d, size=len(a)), cols)]
    return Xs


def run(args) -> list[dict]:
    import yaml
    cfg = yaml.safe_load(open(os.path.join(ROOT, "config", "models.yaml"), encoding="utf-8"))
    W = pd.read_parquet(os.path.join(r1.DATA, "windows_rung1.parquet"))
    feats = json.load(open(os.path.join(r1.DATA, "windows_rung1_features.json"), encoding="utf-8"))
    idx = {f: i for i, f in enumerate(feats)}
    A = [idx[f] for f in feats if f.startswith("fa_")]
    B = [idx[f] for f in feats if f.startswith("fb_")]
    C = list(range(11))
    flow_abs, gap_abs, ipt_abs = idx["flow_absent"], idx["gap_absent"], idx["ipt_absent"]
    if args.family == "mlp":            # a network cannot read NaN: indicators go with the view
        view_cols = {"A": A + [flow_abs], "B": B + [flow_abs], "C": C + [gap_abs, ipt_abs]}
    else:
        view_cols = {"A": A, "B": B, "C": C}
    all_cols = list(range(len(feats)))
    # what a view-limited attacker replaces, indicators included so rows stay consistent
    probe_cols = {"A": A, "B": B, "AB": A + B, "C": C + [gap_abs, ipt_abs]}
    log_cols = np.array([not f.startswith(r1.NO_LOG) for f in feats])
    X_all = W[feats].to_numpy("float32")
    y_all, lab_all = W["y"].to_numpy("int64"), W["label"].to_numpy()

    def make(cols, seed):
        return Hgb(cols, seed) if args.family == "hgb" else Mlp(cols, seed, log_cols, cfg)

    runs = []
    for fold in args.folds:
        tr = ((W.fold != fold) & ~W.late).to_numpy()
        va = ((W.fold != fold) & W.late).to_numpy()
        te = (W.fold == fold).to_numpy()
        Xtr, Xva, Xte = X_all[tr], X_all[va], X_all[te]
        ytr, yva, yte, lte = y_all[tr], y_all[va], y_all[te], lab_all[te]
        presence = Xte[:, flow_abs]
        att, ben = np.flatnonzero(yte == 1), np.flatnonzero(yte == 0)
        for seed in args.seeds:
            t0 = time.time()
            models = {v: make(view_cols[v], seed).fit(Xtr, ytr, Xva, yva) for v in VIEWS}
            shared = make(all_cols, seed).fit(Xtr, ytr, Xva, yva)
            pv = {v: m.predict(Xva) for v, m in models.items()}
            pt = {v: m.predict(Xte) for v, m in models.items()}
            sv, st = shared.predict(Xva), shared.predict(Xte)

            lr = LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000)
            Zva = logits([pv[v] for v in VIEWS])
            cv = StratifiedKFold(5, shuffle=True, random_state=seed)
            crossfit = cross_val_predict(lr, Zva, yva, cv=cv, method="predict_proba")[:, 1]
            lr.fit(Zva, yva)
            t_meta = threshold_for_fpr(crossfit[yva == 0], BUDGET)
            t_shared = threshold_for_fpr(sv[yva == 0], BUDGET)
            t_view = {v: threshold_for_fpr(pv[v][yva == 0], BUDGET) for v in VIEWS}

            def meta_score(p):
                return lr.predict_proba(logits([p[v] for v in VIEWS]))[:, 1]

            rec = {"fold": fold, "seed": seed,
                   "meta": r1.summarise(yte, (meta_score(pt) >= t_meta).astype(int), lte),
                   "shared": r1.summarise(yte, (st >= t_shared).astype(int), lte),
                   "coef": {v: float(c) for v, c in zip(VIEWS, lr.coef_[0])},
                   "probe": {}}
            for v in VIEWS:
                rec[f"view_{v}"] = r1.summarise(yte, (pt[v] >= t_view[v]).astype(int), lte)

            rng = np.random.default_rng(1000 * fold + seed)
            base = {"meta": float((meta_score(pt)[att] >= t_meta).mean()),
                    "shared": float((st[att] >= t_shared).mean())}
            rec["probe"]["none"] = base
            for name in PROBES:
                Xs = substitute(Xte, att, ben, probe_cols[name], presence, rng)
                ps = dict(pt)
                for v in VIEWS:
                    if v in name:
                        ps[v] = models[v].predict(Xs)
                rec["probe"][name] = {
                    "meta": float((meta_score(ps)[att] >= t_meta).mean()),
                    "shared": float((shared.predict(Xs)[att] >= t_shared).mean())}
                for a in r1.ATTACKS:
                    m = lte[att] == a
                    rec["probe"][name][f"meta_{a}"] = float((meta_score(ps)[att][m] >= t_meta).mean())
                    rec["probe"][name][f"shared_{a}"] = float(
                        (shared.predict(Xs)[att][m] >= t_shared).mean())
            runs.append(rec)
            print(f"fold {fold} seed {seed:>4}: rung 3 bal.acc {100*rec['meta']['balanced_accuracy']:.2f} "
                  f"shared {100*rec['shared']['balanced_accuracy']:.2f} | view A/B/C "
                  + "/".join(f"{100*rec[f'view_{v}']['balanced_accuracy']:.1f}" for v in VIEWS)
                  + f" | {time.time() - t0:.0f}s", flush=True)
    return runs


def report(runs: list[dict], family: str) -> str:
    folds = sorted({r["fold"] for r in runs})
    seeds = sorted({r["seed"] for r in runs})

    def pooled(key):
        out = []
        for s in seeds:
            c = {k: sum(r[key][k] for r in runs if r["seed"] == s) for k in ("tp", "fp", "fn", "tn")}
            rec_, fpr = c["tp"] / (c["tp"] + c["fn"]), c["fp"] / (c["fp"] + c["tn"])
            out.append((100 * (rec_ + 1 - fpr) / 2, 100 * rec_, 100 * fpr))
        a = np.array(out)
        return {"balanced_accuracy": a[:, 0].mean(), "recall": a[:, 1].mean(),
                "fpr": a[:, 2].mean(), "sd_over_seeds": a[:, 0].std()}

    def by_fold(key, metric):
        return [100 * np.nanmean([r[key][metric] for r in runs if r["fold"] == f]) for f in folds]

    who = [("meta", "Rung 3: three views, learned fusion"),
           ("shared", f"one {family.upper()} on the shared vector"),
           ("view_C", "view C alone (host behaviour)"), ("view_A", "view A alone (flow statistics)"),
           ("view_B", "view B alone (sequence summary)")]
    md = [f"# Gotham, ladder rung 3 ({family.upper()} family): cost-split views, learned fusion", "",
          f"Same 42,505 windows, folds, seeds {seeds} and 1% budget as rungs 1 and 2. "
          "Percentages on held-out devices.", "",
          "## Pooled over the four folds, mean over seeds", "",
          pd.DataFrame([{"model": t, **pooled(k)} for k, t in who]).round(2).to_markdown(index=False),
          "", "## Per fold, mean over seeds", ""]
    rows = []
    for k, title in who[:2]:
        for m in ["balanced_accuracy", "recall", "fpr"] + [f"recall_{a}" for a in r1.ATTACKS]:
            v = by_fold(k, m)
            rows.append({"model": title.split(":")[0], "metric": m,
                         **{f"fold {f}": x for f, x in zip(folds, v)},
                         "worst": max(v) if m == "fpr" else min(v)})
    md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
           "## What the meta-learner learned", "",
           "Coefficient on each view's logit:", "",
           pd.DataFrame([r["coef"] for r in runs]).agg(["mean", "std", "min", "max"]).round(3)
           .to_markdown(), "",
           "## The probe: one view made to look benign", "",
           "Recall on the test attack windows after the named view's columns are replaced with "
           "a benign window's. 'none' is the unmodified test set. An upper bound on a "
           "view-limited attacker, not a realizable attack.", ""]
    pr = []
    for name in ("none",) + PROBES:
        pr.append({"view replaced": name,
                   "rung 3": 100 * np.mean([r["probe"][name]["meta"] for r in runs]),
                   "shared model": 100 * np.mean([r["probe"][name]["shared"] for r in runs])})
    md += [pd.DataFrame(pr).round(2).to_markdown(index=False), "",
           "The same, per attack class (rung 3 / shared model):", ""]
    pc = []
    for name in PROBES:
        row = {"view replaced": name}
        for a in r1.ATTACKS:
            row[a] = (f"{100*np.nanmean([r['probe'][name][f'meta_{a}'] for r in runs]):.1f} / "
                      f"{100*np.nanmean([r['probe'][name][f'shared_{a}'] for r in runs]):.1f}")
        pc.append(row)
    md += [pd.DataFrame(pc).to_markdown(index=False), ""]
    return "\n".join(md)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--family", choices=["hgb", "mlp"], default="hgb")
    ap.add_argument("--seeds", nargs="+", type=int, default=[42, 7, 2026])
    ap.add_argument("--folds", nargs="+", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--part", default="", help="suffix for a partial run, e.g. f0")
    ap.add_argument("--merge", nargs="+", default=None, help="parts to join instead of training")
    args = ap.parse_args()
    stem = os.path.join(r1.REPORTS, f"gotham_rung3_{args.family}")
    if args.merge:
        runs = []
        for p in args.merge:
            runs += json.load(open(f"{stem}_{p}.json", encoding="utf-8"))["runs"]
    else:
        runs = run(args)
    out = stem + (f"_{args.part}" if args.part else "")
    json.dump({"family": args.family, "runs": runs}, open(out + ".json", "w", encoding="utf-8"),
              indent=1)
    md = report(runs, args.family)
    open(out + ".md", "w", encoding="utf-8").write(md)
    print("\n" + md)
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
