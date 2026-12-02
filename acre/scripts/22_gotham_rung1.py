"""Ladder rung 1 on Gotham: AAD's detector as published.

One shared vector, three architectures (MLP, CNN, LSTM from config/models.yaml,
unchanged), OR fusion: a window is an attack if any model says so. This is the
baseline every later rung has to beat, and the only thing later rungs change is named
in plan section 5.

Not in this run: AAD's validator and its Random-Forest discriminator. Both sit in
front of the detector and both are defined against adversarial examples, which do not
exist for Gotham until the attack phase. This run is the clean-traffic detector.

Protocol:
  * 4 device-held-out folds from scripts/21_gotham_prepare_windows.py, 3 seeds.
  * Scaling as in M1: signed log1p on the heavy-tailed columns, MinMax fitted on the
    training rows only, clipped to [0, 1]. Absent values become 0 and the three
    absence indicators carry the fact of absence.
  * Training exactly as config/models.yaml: Adam 1e-3, batch 1024, up to 30 epochs,
    early stopping on validation loss, binary class weights.
  * Two operating points. 'as published' is argmax per model, then OR. 'budgeted'
    gives every model the same benign false-alarm allowance on the validation slice,
    the largest one for which the OR of the three stays within 1% there.

Reported per plan section 4.4: per fold, pooled, and worst fold, with the spread over
seeds, and separately on the test rows that are not exact copies of a training row.

Writes artifacts/reports/gotham_rung1.{json,md} and, for rung 2, the validation and
test probabilities under artifacts/models/gotham_rung1/.

THE SCHEDULE MATTERS MORE THAN THE ARCHITECTURE HERE. config/models.yaml was tuned for
millions of CICIoT2023 rows: batch 1024 and patience 4. On about 25,000 training
windows that is 25 gradient steps an epoch and a median of 225 to 500 steps in total,
and the networks stop before they have fitted. Run as configured this script reports
that under-trained result, which is the literal 'as configured' number. For a baseline
later rungs can fairly be compared with, pass a schedule sized to the data and a tag:

    22_gotham_rung1.py --batch-size 64 --max-epochs 200 --patience 15 --tag sched

Folds can be run as separate processes (--folds 0 --tag sched_f0, and so on) and
joined afterwards with --merge sched_f0 sched_f1 sched_f2 sched_f3 --tag sched.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import yaml  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from tensorflow import keras  # noqa: E402

from acre.evaluate import binary_metrics, threshold_for_fpr  # noqa: E402
from acre.models import cnn as cnn_mod  # noqa: E402
from acre.models import lstm as lstm_mod  # noqa: E402
from acre.models import mlp as mlp_mod  # noqa: E402
from acre.models.base import build_callbacks, compile_model, set_seeds  # noqa: E402

BUILDERS = {"mlp": mlp_mod.build, "cnn": cnn_mod.build, "lstm": lstm_mod.build}
DATA = os.path.join(ROOT, "data", "processed", "gotham")
REPORTS = os.path.join(ROOT, "artifacts", "reports")
PROBS = os.path.join(ROOT, "artifacts", "models", "gotham_rung1")
ATTACKS = ["Recon", "C2", "BruteForce", "DDoS", "ToolTransfer"]
BUDGET = 0.01
NO_LOG = ("fa_share_", "fb_dir_", "fb_size_", "fb_seq_share", "syn_share",
          "gap_absent", "ipt_absent", "flow_absent")


def scale(train: np.ndarray, others: list[np.ndarray], log_cols: np.ndarray):
    def pre(X):
        X = X.astype("float64").copy()
        X[:, log_cols] = np.sign(X[:, log_cols]) * np.log1p(np.abs(X[:, log_cols]))
        return X
    T = pre(train)
    lo, hi = np.nanmin(T, axis=0), np.nanmax(T, axis=0)
    span = np.where(hi > lo, hi - lo, 1.0)

    def fin(X):
        Z = np.clip((pre(X) - lo) / span, 0.0, 1.0)
        return np.nan_to_num(Z, nan=0.0).astype("float32")
    return fin(train), [fin(o) for o in others]


def hashes(X: np.ndarray) -> np.ndarray:
    return pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()


def summarise(y, pred, labels) -> dict:
    m = binary_metrics(y, pred)
    out = {k: m[k] for k in ("balanced_accuracy", "recall", "fpr", "precision", "f1",
                             "tp", "fp", "fn", "tn")}
    for a in ATTACKS:
        mask = labels == a
        out[f"recall_{a}"] = float(pred[mask].mean()) if mask.any() else float("nan")
    return out


def budget_thresholds(p_val_benign: dict, budget: float) -> tuple[dict, float]:
    """The same per-model allowance for all three, the largest whose OR on validation
    benign rows stays within the pipeline budget."""
    best = None
    for b in np.linspace(budget, budget / 20, 40):
        thr = {n: threshold_for_fpr(p, b) for n, p in p_val_benign.items()}
        fired = np.zeros(len(next(iter(p_val_benign.values()))), dtype=bool)
        for n, p in p_val_benign.items():
            fired |= p >= thr[n]
        if fired.mean() <= budget:
            best = (thr, float(b))
            break
    if best is None:
        b = budget / 20
        best = ({n: threshold_for_fpr(p, b) for n, p in p_val_benign.items()}, float(b))
    return best


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", nargs="+", type=int, default=[42, 7, 2026])
    ap.add_argument("--folds", nargs="+", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--max-epochs", "--epochs", dest="epochs", type=int, default=None)
    ap.add_argument("--batch-size", type=int, default=None)
    ap.add_argument("--patience", type=int, default=None,
                    help="early-stopping patience; the learning-rate patience is half of it")
    ap.add_argument("--tag", default="", help="suffix for every output of this run")
    ap.add_argument("--inner-holdout", action="store_true",
                    help="for rung 2's nested stacking: for each test fold, also hold out each "
                         "other fold in turn, train on the remaining two, and save the "
                         "predictions on the inner fold. Devices the models never saw, and "
                         "none of them test devices. Saves probabilities only, no report.")
    ap.add_argument("--merge", nargs="+", default=None,
                    help="join the reports of these tags instead of training")
    args = ap.parse_args()
    tag = f"_{args.tag}" if args.tag else ""
    probs_dir = PROBS + tag

    cfg = yaml.safe_load(open(os.path.join(ROOT, "config", "models.yaml"), encoding="utf-8"))
    tcfg = dict(cfg["training"])
    if args.batch_size:
        tcfg["batch_size"] = args.batch_size
    if args.epochs:
        tcfg["epochs"] = args.epochs
    if args.patience:
        tcfg["early_stopping"] = {**tcfg["early_stopping"], "patience": args.patience}
        tcfg["reduce_lr"] = {**tcfg["reduce_lr"], "patience": max(2, args.patience // 2)}
    schedule = (f"batch {tcfg['batch_size']}, up to {tcfg['epochs']} epochs, "
                f"early-stopping patience {tcfg['early_stopping']['patience']}")
    batch = int(tcfg["batch_size"])
    W = pd.read_parquet(os.path.join(DATA, "windows_rung1.parquet"))
    feats = json.load(open(os.path.join(DATA, "windows_rung1_features.json"), encoding="utf-8"))
    log_cols = np.array([not f.startswith(NO_LOG) for f in feats])
    X_all = W[feats].to_numpy("float32")
    y_all, lab_all = W["y"].to_numpy("int64"), W["label"].to_numpy()
    h_all = hashes(np.nan_to_num(X_all, nan=-1.0))
    os.makedirs(probs_dir, exist_ok=True)
    os.makedirs(REPORTS, exist_ok=True)
    print(f"{len(W):,} windows, {len(feats)} features, seeds {args.seeds}, folds {args.folds}",
          flush=True)

    runs = []
    if args.merge:
        for m in args.merge:
            part = json.load(open(os.path.join(REPORTS, f"gotham_rung1_{m}.json"),
                                  encoding="utf-8"))
            runs += part["runs"]
            schedule, batch = part["schedule"], part["batch"]
        args.folds = sorted({r["fold"] for r in runs})
        args.seeds = sorted({r["seed"] for r in runs})
    pairs = ([(f, i) for f in args.folds for i in range(4) if i != f]
             if args.inner_holdout else [(f, None) for f in args.folds])
    for fold, inner in ([] if args.merge else pairs):
        held = ((W.fold == fold) | (W.fold == inner)) if inner is not None else (W.fold == fold)
        tr = (~held & ~W.late).to_numpy()
        va = (~held & W.late).to_numpy()
        te = (W.fold == (fold if inner is None else inner)).to_numpy()
        stem = f"fold{fold}" + (f"_inner{inner}" if inner is not None else "")
        Xtr, (Xva, Xte) = scale(X_all[tr], [X_all[va], X_all[te]], log_cols)
        ytr, yva, yte, lte = y_all[tr], y_all[va], y_all[te], lab_all[te]
        novel = ~np.isin(h_all[te], h_all[tr | va])
        n0, n1 = int((ytr == 0).sum()), int((ytr == 1).sum())
        cw = {0: len(ytr) / (2 * n0), 1: len(ytr) / (2 * n1)}
        Ytr = keras.utils.to_categorical(ytr, 2).astype("float32")
        Yva = keras.utils.to_categorical(yva, 2).astype("float32")

        for seed in args.seeds:
            p_va, p_te, info = {}, {}, {}
            for name in ("mlp", "cnn", "lstm"):
                set_seeds(seed)
                model = BUILDERS[name](n_features=len(feats), **cfg["models"][name])
                compile_model(model, tcfg["optimizer"], float(tcfg["learning_rate"]))
                t0 = time.time()
                hist = model.fit(Xtr, Ytr, validation_data=(Xva, Yva),
                                 epochs=int(tcfg["epochs"]),
                                 batch_size=int(tcfg["batch_size"]),
                                 callbacks=build_callbacks(tcfg), class_weight=cw, verbose=0)
                # float64 so that a threshold one ulp above a tied score stays above it
                p_va[name] = model.predict(Xva, batch_size=4096, verbose=0)[:, 1].astype("float64")
                p_te[name] = model.predict(Xte, batch_size=4096, verbose=0)[:, 1].astype("float64")
                info[name] = {"epochs": len(hist.history["loss"]),
                              "seconds": round(time.time() - t0, 1)}
            np.savez_compressed(os.path.join(probs_dir, f"{stem}_seed{seed}.npz"),
                                val_idx=np.flatnonzero(va), test_idx=np.flatnonzero(te),
                                **{f"val_{n}": p for n, p in p_va.items()},
                                **{f"test_{n}": p for n, p in p_te.items()})
            if inner is not None:
                print(f"{stem} seed {seed}: saved, "
                      f"{sum(i['seconds'] for i in info.values()):.0f}s", flush=True)
                continue

            rec = {"fold": fold, "seed": seed, "train_rows": int(tr.sum()),
                   "test_rows": int(te.sum()), "test_novel_rows": int(novel.sum()),
                   "fit": info, "argmax": {}, "budget": {}}
            # as published: argmax per model, then OR
            preds = {n: (p >= 0.5).astype(int) for n, p in p_te.items()}
            preds["or"] = np.maximum.reduce(list(preds.values()))
            for n, pr in preds.items():
                rec["argmax"][n] = summarise(yte, pr, lte)
            rec["argmax"]["or_novel"] = summarise(yte[novel], preds["or"][novel], lte[novel])
            # budgeted: one shared allowance, OR within 1% on validation benign rows
            thr, share = budget_thresholds({n: p[yva == 0] for n, p in p_va.items()}, BUDGET)
            bp = {n: (p_te[n] >= thr[n]).astype(int) for n in p_te}
            bp["or"] = np.maximum.reduce(list(bp.values()))
            for n, pr in bp.items():
                rec["budget"][n] = summarise(yte, pr, lte)
            rec["budget"]["or_novel"] = summarise(yte[novel], bp["or"][novel], lte[novel])
            rec["budget"]["per_model_allowance"] = share
            runs.append(rec)
            a, b = rec["argmax"]["or"], rec["budget"]["or"]
            print(f"fold {fold} seed {seed:>4}: OR argmax bal.acc {100*a['balanced_accuracy']:.2f} "
                  f"recall {100*a['recall']:.2f} FPR {100*a['fpr']:.2f} | at 1% budget "
                  f"recall {100*b['recall']:.2f} FPR {100*b['fpr']:.2f} | "
                  f"{sum(i['seconds'] for i in info.values()):.0f}s", flush=True)

    if args.inner_holdout:
        return 0
    json.dump({"budget": BUDGET, "schedule": schedule, "batch": batch, "features": feats,
               "runs": runs},
              open(os.path.join(REPORTS, f"gotham_rung1{tag}.json"), "w", encoding="utf-8"),
              indent=1)

    # ---- tables ---------------------------------------------------------------
    def table(point: str, keys: list[str], who: list[str]) -> pd.DataFrame:
        rows = []
        for n in who:
            per_fold = {f: np.mean([[r[point][n][k] for k in keys] for r in runs
                                    if r["fold"] == f], axis=0) for f in args.folds}
            M = np.array(list(per_fold.values()))
            per_seed = np.array([np.mean([[r[point][n][k] for k in keys] for r in runs
                                          if r["seed"] == s], axis=0) for s in args.seeds])
            for j, k in enumerate(keys):
                better_low = k == "fpr"
                rows.append({"model": n.upper(), "metric": k,
                             "mean_of_folds": 100 * M[:, j].mean(),
                             "worst_fold": 100 * (M[:, j].max() if better_low else np.nanmin(M[:, j])),
                             "best_fold": 100 * (M[:, j].min() if better_low else np.nanmax(M[:, j])),
                             "sd_over_seeds": 100 * per_seed[:, j].std()})
        return pd.DataFrame(rows)

    def pooled(point: str, n: str) -> dict:
        """Counts added over the four folds, so each window is tested once per seed."""
        out = []
        for s in args.seeds:
            c = {k: sum(r[point][n][k] for r in runs if r["seed"] == s)
                 for k in ("tp", "fp", "fn", "tn")}
            rec, fpr = c["tp"] / (c["tp"] + c["fn"]), c["fp"] / (c["fp"] + c["tn"])
            out.append((100 * (rec + 1 - fpr) / 2, 100 * rec, 100 * fpr))
        a = np.array(out)
        return {"balanced_accuracy": a[:, 0].mean(), "recall": a[:, 1].mean(),
                "fpr": a[:, 2].mean(), "sd_bal_acc": a[:, 0].std()}

    head = ["balanced_accuracy", "recall", "fpr"]
    cls = [f"recall_{a}" for a in ATTACKS]
    md = ["# Gotham, ladder rung 1: AAD's detector as published", "",
          f"{len(W):,} windows, {len(feats)} features in one shared vector, 4 device-held-out "
          f"folds, seeds {args.seeds}. All figures are percentages on held-out devices.", "",
          f"Schedule: {schedule}. Median gradient steps before early stopping: "
          + ", ".join(f"{n.upper()} "
                      f"{int(np.median([r['fit'][n]['epochs'] * -(-r['train_rows'] // batch) for r in runs]))}"
                      for n in ("mlp", "cnn", "lstm")) + ".", ""]
    for point, title in (("argmax", "As published: argmax per model, then OR"),
                         ("budget", "Budgeted: OR held to a 1% false-alarm budget on validation")):
        md += [f"## {title}", "", "Pooled over the four folds (each window tested once), "
               "mean over seeds:", ""]
        md += [pd.DataFrame([{"model": n.upper(), **pooled(point, n)}
                             for n in ("mlp", "cnn", "lstm", "or", "or_novel")])
               .round(2).to_markdown(index=False), "",
               "Per fold (mean over seeds), with the worst and best fold:", "",
               table(point, head, ["mlp", "cnn", "lstm", "or"]).round(2).to_markdown(index=False),
               "", "Recall per attack class, OR fusion:", "",
               table(point, cls, ["or"]).round(2).to_markdown(index=False), "",
               "OR fusion per fold, mean over seeds:", ""]
        pf = []
        for f in args.folds:
            rr = [r for r in runs if r["fold"] == f]
            pf.append({"fold": f, **{k: 100 * np.mean([r[point]["or"][k] for r in rr])
                                     for k in head + cls}})
        md += [pd.DataFrame(pf).round(2).to_markdown(index=False), ""]
    md += [f"Model fitting took {sum(i['seconds'] for r in runs for i in r['fit'].values()):.0f} "
           "s in total on CPU.", ""]
    open(os.path.join(REPORTS, f"gotham_rung1{tag}.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n" + "\n".join(md))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
