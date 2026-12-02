"""Ladder rung 2 on Gotham: the same three networks, a LEARNED fusion rule.

Rung 1 to rung 2 changes one thing. The shared vector and the three architectures
stay; the OR is replaced by a meta-learner that reads the three models' outputs and
decides. Nothing is retrained: the base models' probabilities come from
scripts/22_gotham_rung1.py, so any difference from rung 1 is the fusion rule alone.

The meta-learner is a logistic regression on the three logits. It is trained on rows
the base models did not take a gradient from, and where those rows come from is the
one real choice here (--meta-source):

  val     the validation slice: the last 20% of each TRAINING device's capture. Free,
          and clean with respect to the test devices, but these are devices the base
          models did train on, so their outputs there are more confident than they
          will be on a device they have never seen.
  nested  outputs on devices the base models never saw, from a second set of base
          models trained with one more fold held out (22_gotham_rung1.py
          --inner-holdout). This is the textbook stacking protocol and costs three
          more trainings per model.

Both rungs are compared at the same operating point: a threshold giving a 1% benign
false-alarm rate, set on rows the test devices have no part in. For the meta-learner
that threshold is set on cross-fitted scores, so it is never set on the rows the
meta-learner was fitted to.

Writes artifacts/reports/gotham_rung2<tag>.{json,md}.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import sys

import numpy as np
import pandas as pd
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

MODELS = ("mlp", "cnn", "lstm")
BUDGET = r1.BUDGET
HEAD = ["balanced_accuracy", "recall", "fpr"]
CLS = [f"recall_{a}" for a in r1.ATTACKS]


def logits(cols: list[np.ndarray]) -> np.ndarray:
    P = np.clip(np.column_stack(cols).astype("float64"), 1e-6, 1 - 1e-6)
    return np.log(P / (1 - P))


def meta_fit_predict(Z_fit, y_fit, Z_test, seed):
    """Returns (cross-fitted scores on the fitting rows, scores on the test rows, model)."""
    lr = LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000)
    cv = StratifiedKFold(5, shuffle=True, random_state=seed)
    crossfit = cross_val_predict(lr, Z_fit, y_fit, cv=cv, method="predict_proba")[:, 1]
    lr.fit(Z_fit, y_fit)
    return crossfit, lr.predict_proba(Z_test)[:, 1], lr


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="", help="which rung 1 run to fuse, e.g. sched")
    ap.add_argument("--meta-source", choices=["val", "nested"], default="val")
    ap.add_argument("--nested-tag", default=None,
                    help="tag prefix of the inner-holdout runs, default <tag>_inner")
    args = ap.parse_args()
    tag = f"_{args.tag}" if args.tag else ""
    out_tag = tag + ("_nested" if args.meta_source == "nested" else "")
    probs_dir = r1.PROBS + tag

    W = pd.read_parquet(os.path.join(r1.DATA, "windows_rung1.parquet"))
    feats = json.load(open(os.path.join(r1.DATA, "windows_rung1_features.json"), encoding="utf-8"))
    y_all, lab_all, fold_all = W["y"].to_numpy("int64"), W["label"].to_numpy(), W["fold"].to_numpy()
    late = W["late"].to_numpy()
    h_all = r1.hashes(np.nan_to_num(W[feats].to_numpy("float32"), nan=-1.0))

    runs, coefs = [], []
    # a run made one fold per process leaves its probabilities in <tag>_f<k> folders
    paths = sorted(glob.glob(os.path.join(probs_dir, "fold*_seed*.npz"))
                   + glob.glob(os.path.join(probs_dir + "_f[0-9]", "fold*_seed*.npz")))
    if not paths:
        raise SystemExit(f"no rung 1 probabilities under {probs_dir}")
    for path in paths:
        fold, seed = (int(s) for s in os.path.basename(path)[4:-4].split("_seed"))
        z = np.load(path)
        vi, ti = z["val_idx"], z["test_idx"]
        yva, yte, lte = y_all[vi], y_all[ti], lab_all[ti]
        novel = ~np.isin(h_all[ti], h_all[fold_all != fold])
        Zte = logits([z[f"test_{n}"] for n in MODELS])
        rec = {"fold": fold, "seed": seed}

        # where the meta-learner learns
        if args.meta_source == "val":
            Zfit, yfit = logits([z[f"val_{n}"] for n in MODELS]), yva
        else:
            nt = args.nested_tag or f"{args.tag}_inner"
            Zs, ys = [], []
            for inner in sorted(set(range(4)) - {fold}):
                hit = glob.glob(os.path.join(r1.PROBS + f"_{nt}*",
                                             f"fold{fold}_inner{inner}_seed{seed}.npz"))
                if len(hit) != 1:
                    raise SystemExit(f"expected one inner file for fold {fold} inner {inner} "
                                     f"seed {seed}, found {len(hit)}")
                q = np.load(hit[0])
                Zs.append(logits([q[f"test_{n}"] for n in MODELS]))
                ys.append(y_all[q["test_idx"]])
            Zfit, yfit = np.vstack(Zs), np.concatenate(ys)
        rec["meta_fit_rows"], rec["meta_fit_attacks"] = int(len(yfit)), int(yfit.sum())

        crossfit, s_te, lr = meta_fit_predict(Zfit, yfit, Zte, seed)
        coefs.append({"fold": fold, "seed": seed, "intercept": float(lr.intercept_[0]),
                      **{n: float(c) for n, c in zip(MODELS, lr.coef_[0])}})
        thr = threshold_for_fpr(crossfit[yfit == 0], BUDGET)
        rec["meta"] = r1.summarise(yte, (s_te >= thr).astype(int), lte)
        rec["meta_novel"] = r1.summarise(yte[novel], (s_te[novel] >= thr).astype(int), lte[novel])
        rec["meta_argmax"] = r1.summarise(yte, (s_te >= 0.5).astype(int), lte)

        # the fixed rules, recomputed from the same probabilities, same budget
        # float64 so that a threshold one ulp above a tied score stays above it
        pv = {n: z[f"val_{n}"].astype("float64") for n in MODELS}
        pt = {n: z[f"test_{n}"].astype("float64") for n in MODELS}
        t_or, _ = r1.budget_thresholds({n: p[yva == 0] for n, p in pv.items()}, BUDGET)
        or_pred = np.maximum.reduce([(pt[n] >= t_or[n]).astype(int) for n in MODELS])
        rec["or"] = r1.summarise(yte, or_pred, lte)
        rec["or_novel"] = r1.summarise(yte[novel], or_pred[novel], lte[novel])
        mean_v, mean_t = np.mean(list(pv.values()), axis=0), np.mean(list(pt.values()), axis=0)
        t_mean = threshold_for_fpr(mean_v[yva == 0], BUDGET)
        rec["mean"] = r1.summarise(yte, (mean_t >= t_mean).astype(int), lte)
        for n in MODELS:
            t_n = threshold_for_fpr(pv[n][yva == 0], BUDGET)
            rec[n] = r1.summarise(yte, (pt[n] >= t_n).astype(int), lte)
        # how hard are the meta-learner's fitting rows next to the test rows?
        rec["fit_vs_test"] = {
            n: {"fit_recall_at_0.5": float((Zfit[yfit == 1, i] >= 0).mean()),
                "test_recall_at_0.5": float((Zte[yte == 1, i] >= 0).mean()),
                "fit_fpr_at_0.5": float((Zfit[yfit == 0, i] >= 0).mean()),
                "test_fpr_at_0.5": float((Zte[yte == 0, i] >= 0).mean())}
            for i, n in enumerate(MODELS)}
        runs.append(rec)

    folds = sorted({r["fold"] for r in runs})
    seeds = sorted({r["seed"] for r in runs})
    who = [("meta", "Rung 2: learned meta-learner"), ("or", "Rung 1: OR fusion"),
           ("mean", "mean of the three probabilities"), ("mlp", "MLP alone"),
           ("cnn", "CNN alone"), ("lstm", "LSTM alone"),
           ("meta_novel", "Rung 2, novel test rows only"),
           ("or_novel", "Rung 1, novel test rows only")]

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

    schedule = json.load(open(os.path.join(r1.REPORTS, f"gotham_rung1{tag}.json"),
                              encoding="utf-8")).get("schedule", "as configured: batch 1024, patience 4")
    md = ["# Gotham, ladder rung 2: the same networks, a learned fusion rule", "",
          f"Base models: rung 1 run `{args.tag or 'as configured'}` ({schedule}). Meta-learner: "
          f"logistic regression on three logits, fitted on **{args.meta_source}** rows "
          f"(median {int(np.median([r['meta_fit_rows'] for r in runs])):,} rows, "
          f"{int(np.median([r['meta_fit_attacks'] for r in runs])):,} attacks). Every row below is "
          f"at a 1% benign false-alarm budget set off the test devices. 4 device-held-out folds, "
          f"seeds {seeds}, percentages.", "",
          "## Pooled over the four folds, mean over seeds", "",
          pd.DataFrame([{"rule": title, **pooled(k)} for k, title in who]).round(2)
          .to_markdown(index=False), "",
          "## Per fold, mean over seeds", ""]
    rows = []
    for k, title in who[:2]:
        for m in HEAD + CLS:
            v = by_fold(k, m)
            rows.append({"rule": title.split(":")[0], "metric": m,
                         **{f"fold {f}": x for f, x in zip(folds, v)},
                         "worst": max(v) if m == "fpr" else min(v)})
    md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
           "## What the meta-learner learned", "",
           "Mean coefficient on each model's logit (a larger weight means more trust):", "",
           pd.DataFrame(coefs).drop(columns=["fold", "seed"]).agg(["mean", "std", "min", "max"])
           .round(3).to_markdown(), "",
           "## Are the meta-learner's fitting rows as hard as the test rows?", "",
           "Each base model at its own 0.5 cut, on the rows the meta-learner was fitted to and "
           "on the test devices. A large gap means the meta-learner learned from outputs more "
           "confident than the ones it is asked to fuse.", ""]
    gap = []
    for n in MODELS:
        gap.append({"model": n.upper(),
                    **{k: 100 * np.mean([r["fit_vs_test"][n][k] for r in runs])
                       for k in ("fit_recall_at_0.5", "test_recall_at_0.5",
                                 "fit_fpr_at_0.5", "test_fpr_at_0.5")}})
    md += [pd.DataFrame(gap).round(2).to_markdown(index=False), ""]
    json.dump({"meta_source": args.meta_source, "runs": runs, "coefficients": coefs},
              open(os.path.join(r1.REPORTS, f"gotham_rung2{out_tag}.json"), "w", encoding="utf-8"),
              indent=1)
    open(os.path.join(r1.REPORTS, f"gotham_rung2{out_tag}.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
