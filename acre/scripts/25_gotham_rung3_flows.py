"""Ladder rung 3 on Gotham, per-flow form: views A and B at their own unit.

scripts/24 split the window's 56 columns by cost. There views A and B were summaries
of the flows a host STARTED in the window, so they existed in a quarter of windows
and in 14.5% of C2 windows. This script gives each view its natural unit:

  view A  a model on every FLOW's statistics          14.0 million flows
  view B  a 1D-CNN on every flow's PACKET SEQUENCE     2.3 million sequences
  view C  a model on every HOST WINDOW                 42,505 windows (as before)

and carries each flow's verdict to the window, which is where the decision is made:

  ATTRIBUTION. A flow belongs to every 60 s window between its first and last packet,
  for its initiator, and for its responder if the responder sent anything. Every
  packet a host sends sits inside some flow's span, so every window gets a view A
  verdict, where the window-level form covered 23.5%. Per window and per view the
  flow scores are reduced to their maximum and their mean, and those are what the
  meta-learner reads.

Two limits of that attribution, both stated in the report. A flow's statistics
describe its whole life, so a window early in a long flow is scored with knowledge of
packets that came later: fair for comparing designs offline, not available to a
detector running live. And a flow counts for every window in its span, whether or not
it carried a packet in that particular minute.

Stages:
  --stage prep    flatten flows, sequences and the flow-to-window pairs to .npy
  --stage views   train the view models for some folds, save window-level outputs
  --stage fuse    meta-learner, evaluation, probe, report

Two families share view B's CNN. 'plan' is the plan's own choice of models, boosted
trees on A and C. 'network' puts AAD's MLP on A and C.
"""
from __future__ import annotations

import argparse
import glob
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


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


r3 = _load("rung3", "24_gotham_rung3.py")
r1 = r3.r1
from acre.evaluate import threshold_for_fpr  # noqa: E402
from acre.extract.gotham import TRAIN_EXCLUDED  # noqa: E402

OUT = r1.DATA
FV = os.path.join(OUT, "flowviews")
VIEWS_DIR = os.path.join(ROOT, "artifacts", "models", "gotham_rung3_flows")
FLOW_FEATS = ["duration_s", "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd", "len_min",
              "len_max", "len_mean", "len_std", "iat_mean", "iat_std", "iat_min",
              "iat_max", "syn", "ack", "fin", "rst", "psh", "urg", "bytes_per_s",
              "pkts_per_s"]
PROTOS = (6, 17, 1, 47)
N_LOG = len(FLOW_FEATS)                 # the protocol flags are not log-scaled
DDOS_CAP, DDOS_CAP_VAL = 50_000, 10_000
BUDGET = r1.BUDGET
FAMILIES = {"plan": ("a_hgb", "c_hgb"), "network": ("a_mlp", "c_mlp")}
# The models the first plan named (scripts/29): LightGBM on A, a Transformer on B, a GNN
# on C. 'swapA' and 'swapAB' change one model at a time from 'plan' towards 'first',
# so each swap can be read on its own. Their outputs live in FIRSTPLAN_DIR, which also
# holds a copy of every earlier output.
FIRST_PLAN = {"first": ("a_lgbm", "c_gnn"), "swapA": ("a_lgbm", "c_hgb"),
              "swapAB": ("a_lgbm", "c_hgb"), "first_nosame": ("a_lgbm", "c_gnn_nosame")}
B_KEY = {"first": "b_tf", "swapAB": "b_tf", "first_nosame": "b_tf"}          # every other family reads the 1D-CNN, 'b'
FIRSTPLAN_DIR = os.path.join(ROOT, "artifacts", "models", "gotham_views_firstplan")
FAMILY_TITLES = {
    "first": "LightGBM on view A, a Transformer on view B, a GNN on view C (the first plan's models)",
    "plan": "scikit-learn boosted trees on views A and C, 1D-CNN on view B (the earlier stand-ins)",
    "network": "AAD's MLP on views A and C, 1D-CNN on view B",
    "swapA": "LightGBM on view A, 1D-CNN on view B, boosted trees on view C",
    "swapAB": "LightGBM on view A, a Transformer on view B, boosted trees on view C",
    "first_nosame": "ablation: the first plan's models, GNN without cross-capture 'same' edges"}
SWAP_CHAIN = ("plan", "swapA", "swapAB", "first", "first_nosame")


# --------------------------------------------------------------------------- prep
def prep() -> None:
    os.makedirs(FV, exist_ok=True)
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"),
                        columns=["device", "scenario", "meta_host", "window", "fold", "late"])
    W["row"] = np.arange(len(W), dtype="int32")
    cut = {k: np.quantile(g["window"].to_numpy(), 0.8)
           for k, g in W.groupby(["device", "scenario"])}
    fold_of = W.drop_duplicates("device").set_index("device")["fold"].to_dict()

    XA, y, use, ddos, fold, late = [], [], [], [], [], []
    pair_flow, pair_win, seq_tok, seq_flow, seq_len = [], [], [], [], []
    base = 0
    for path in sorted(glob.glob(os.path.join(OUT, "flows", "*.parquet"))):
        dev = os.path.basename(path)[:-8]
        if dev not in fold_of:
            continue
        f = pd.read_parquet(path, columns=["flow_id", "scenario", "meta_src", "meta_dst",
                                           "window", "meta_t_start_us", "proto", "label"]
                            + FLOW_FEATS)
        n = len(f)
        X = np.empty((n, N_LOG + len(PROTOS)), dtype="float32")
        X[:, :N_LOG] = f[FLOW_FEATS].to_numpy("float32")
        for j, code in enumerate(PROTOS):
            X[:, N_LOG + j] = (f["proto"].to_numpy() == code)
        XA.append(X)
        lab = f["label"].to_numpy()
        y.append((lab != "Benign").astype("int8"))
        use.append(~np.isin(lab, TRAIN_EXCLUDED))
        ddos.append(lab == "DDoS")
        fold.append(np.full(n, fold_of[dev], dtype="int8"))
        c = np.array([cut.get((dev, s), np.inf) for s in f["scenario"].to_numpy()])
        late.append(f["window"].to_numpy() > c)

        # flow -> every window in its span, for the initiator and a responder that replied
        w0 = f["window"].to_numpy()
        w1 = ((f["meta_t_start_us"].to_numpy()
               + (f["duration_s"].to_numpy() * 1e6)) // 60_000_000).astype("int64")
        span = (w1 - w0 + 1).astype("int64")
        idx = np.repeat(np.arange(n), span)
        win = np.repeat(w0, span) + (np.arange(len(idx)) - np.repeat(np.cumsum(span) - span, span))
        wd = W[W["device"] == dev][["meta_host", "window", "row"]]
        replied = f["pkts_bwd"].to_numpy() > 0
        for host_col, keep in (("meta_src", np.ones(n, bool)), ("meta_dst", replied)):
            k = keep[idx]
            p = pd.DataFrame({"flow": idx[k], "meta_host": f[host_col].to_numpy()[idx[k]],
                              "window": win[k]})
            p = p.merge(wd, on=["meta_host", "window"], how="inner")
            pair_flow.append((p["flow"].to_numpy() + base).astype("int32"))
            pair_win.append(p["row"].to_numpy("int32"))

        with np.load(os.path.join(OUT, "seqs", dev + ".npz")) as z:
            ids, tok = z["flow_id"], z["tokens"]
        pos = pd.Series(np.arange(n), index=f["flow_id"].to_numpy()).reindex(ids).to_numpy()
        seq_tok.append(tok.astype("uint8"))
        seq_flow.append((pos + base).astype("int32"))
        seq_len.append(np.minimum(32, (f["pkts_fwd"] + f["pkts_bwd"]).to_numpy()[pos]).astype("uint8"))
        base += n

    def save(name, parts):
        a = np.concatenate(parts)
        np.save(os.path.join(FV, name + ".npy"), a)
        return a
    XA = save("XA", XA)
    save("flow_y", y); save("flow_use", use); save("flow_ddos", ddos)
    save("flow_fold", fold); save("flow_late", late)
    pf, pw = save("pair_flow", pair_flow), save("pair_win", pair_win)
    save("seq_tok", seq_tok); sf = save("seq_flow", seq_flow); save("seq_len", seq_len)
    covered = np.zeros(len(W), bool)
    covered[pw] = True
    has_seq = np.zeros(len(XA), bool)
    has_seq[sf] = True
    cov_b = np.zeros(len(W), bool)
    cov_b[pw[has_seq[pf]]] = True
    print(f"{len(XA):,} flows, {len(sf):,} sequences, {len(pf):,} flow-window pairs")
    print(f"windows with a view A verdict: {100 * covered.mean():.2f}%   "
          f"with a view B verdict: {100 * cov_b.mean():.2f}%")


# -------------------------------------------------------------------------- views
def load_fv():
    g = lambda n: np.load(os.path.join(FV, n + ".npy"), mmap_mode="r")  # noqa: E731
    return {n: g(n) for n in ("XA", "flow_y", "flow_use", "flow_ddos", "flow_fold", "flow_late",
                              "pair_flow", "pair_win", "seq_tok", "seq_flow", "seq_len")}


def capped(mask, ddos, cap, rng):
    """Row indices under `mask`, with the flood flows cut to `cap`."""
    idx = np.flatnonzero(mask)
    d = ddos[idx]
    flood = idx[d]
    if len(flood) > cap:
        flood = rng.choice(flood, size=cap, replace=False)
    return np.sort(np.concatenate([idx[~d], flood]))


def chunks(n, size):
    for a in range(0, n, size):
        yield slice(a, min(n, a + size))


def scale_flows(X, lo, span):
    Z = X.astype("float64")
    Z[:, :N_LOG] = np.log1p(np.abs(Z[:, :N_LOG]))
    return np.clip((Z - lo) / span, 0.0, 1.0).astype("float32")


def encode_seq(tok, length):
    """(n, 32, 3) tokens -> (n, 32, 9): direction, size bin, six TCP flag bits, mask."""
    n = len(tok)
    X = np.zeros((n, 32, 9), dtype="float32")
    X[:, :, 0] = tok[:, :, 0]
    X[:, :, 1] = tok[:, :, 1] / 15.0
    fl = tok[:, :, 2]
    for b in range(6):
        X[:, :, 2 + b] = (fl >> b) & 1
    X[:, :, 8] = np.arange(32)[None, :] < np.asarray(length)[:, None]
    return X


def fit_keras(model, Xtr, ytr, Xva, yva, seed, batch):
    from tensorflow import keras
    from acre.models.base import compile_model
    compile_model(model, "adam", 1e-3)
    cb = [keras.callbacks.EarlyStopping(monitor="val_loss", patience=8, restore_best_weights=True),
          keras.callbacks.ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=4, min_lr=1e-5)]
    cw = {0: len(ytr) / (2 * max(1, (ytr == 0).sum())), 1: len(ytr) / (2 * max(1, (ytr == 1).sum()))}
    to1h = lambda v: keras.utils.to_categorical(v, 2).astype("float32")  # noqa: E731
    h = model.fit(Xtr, to1h(ytr), validation_data=(Xva, to1h(yva)), epochs=100, batch_size=batch,
                  callbacks=cb, class_weight=cw, verbose=0)
    return len(h.history["loss"])


def to_windows(score, pair_flow, pair_win, n_win):
    """Max and mean of the flow scores attributed to each window. NaN where no flow has one."""
    s = score[pair_flow]
    ok = ~np.isnan(s)
    g = pd.Series(s[ok]).groupby(pair_win[ok]).agg(["max", "mean"])
    mx, mn = np.full(n_win, np.nan), np.full(n_win, np.nan)
    mx[g.index.to_numpy()], mn[g.index.to_numpy()] = g["max"].to_numpy(), g["mean"].to_numpy()
    return mx, mn


def views(args) -> None:
    import yaml
    from tensorflow import keras
    from acre.models.base import set_seeds
    cfg = yaml.safe_load(open(os.path.join(ROOT, "config", "models.yaml"), encoding="utf-8"))
    os.makedirs(VIEWS_DIR, exist_ok=True)
    fv = load_fv()
    XA, fy, pf, pw = fv["XA"], np.asarray(fv["flow_y"]), np.asarray(fv["pair_flow"]), np.asarray(fv["pair_win"])
    use, ddos = np.asarray(fv["flow_use"]), np.asarray(fv["flow_ddos"])
    ffold, flate = np.asarray(fv["flow_fold"]), np.asarray(fv["flow_late"])
    sflow, stok, slen = np.asarray(fv["seq_flow"]), fv["seq_tok"], np.asarray(fv["seq_len"])
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"))
    feats = json.load(open(os.path.join(OUT, "windows_rung1_features.json"), encoding="utf-8"))
    idx = {f: i for i, f in enumerate(feats)}
    Xw, yw = W[feats].to_numpy("float32"), W["y"].to_numpy("int64")
    log_cols = np.array([not f.startswith(r1.NO_LOG) for f in feats])
    C = list(range(11))
    n_win, n_flow = len(W), len(fy)

    for fold in args.folds:
        tr_w = ((W.fold != fold) & ~W.late).to_numpy()
        va_w = ((W.fold != fold) & W.late).to_numpy()
        for seed in args.seeds:
            t0 = time.time()
            rng = np.random.default_rng(100 * fold + seed)
            tr = capped((ffold != fold) & ~flate & use, ddos, DDOS_CAP, rng)
            va = capped((ffold != fold) & flate & use, ddos, DDOS_CAP_VAL, rng)
            Xtr, ytr, Xva, yva = np.asarray(XA[tr]), fy[tr], np.asarray(XA[va]), fy[va]
            out = {}

            # view A, boosted trees
            hgb = HistGradientBoostingClassifier(class_weight="balanced", random_state=seed).fit(Xtr, ytr)
            pa = np.empty(n_flow, dtype="float64")
            for s in chunks(n_flow, 2_000_000):
                pa[s] = hgb.predict_proba(np.asarray(XA[s]))[:, 1]
            out["a_hgb_max"], out["a_hgb_mean"] = to_windows(pa, pf, pw, n_win)

            # view A, AAD's MLP
            T = Xtr.astype("float64")
            T[:, :N_LOG] = np.log1p(np.abs(T[:, :N_LOG]))
            lo, hi = T.min(axis=0), T.max(axis=0)
            span = np.where(hi > lo, hi - lo, 1.0)
            set_seeds(seed)
            mlp = r1.BUILDERS["mlp"](n_features=Xtr.shape[1], **cfg["models"]["mlp"])
            ep_a = fit_keras(mlp, scale_flows(Xtr, lo, span), ytr, scale_flows(Xva, lo, span), yva, seed, 256)
            for s in chunks(n_flow, 1_000_000):
                pa[s] = mlp.predict(scale_flows(np.asarray(XA[s]), lo, span), batch_size=65536, verbose=0)[:, 1]
            out["a_mlp_max"], out["a_mlp_mean"] = to_windows(pa, pf, pw, n_win)

            # view B, 1D-CNN on the packet sequence
            in_tr = np.zeros(n_flow, bool); in_tr[tr] = True
            in_va = np.zeros(n_flow, bool); in_va[va] = True
            s_tr, s_va = np.flatnonzero(in_tr[sflow]), np.flatnonzero(in_va[sflow])
            set_seeds(seed)
            inp = keras.Input(shape=(32, 9))
            x = keras.layers.Conv1D(64, 3, padding="same", activation="relu")(inp)
            x = keras.layers.MaxPooling1D(2)(x)
            x = keras.layers.Conv1D(128, 3, padding="same", activation="relu")(x)
            x = keras.layers.GlobalMaxPooling1D()(x)
            x = keras.layers.Dense(64, activation="relu")(x)
            x = keras.layers.Dropout(0.2)(x)
            cnn = keras.Model(inp, keras.layers.Dense(2, activation="softmax")(x))
            ep_b = fit_keras(cnn, encode_seq(np.asarray(stok[s_tr]), slen[s_tr]), fy[sflow[s_tr]],
                             encode_seq(np.asarray(stok[s_va]), slen[s_va]), fy[sflow[s_va]], seed, 256)
            pb = np.full(n_flow, np.nan)
            for s in chunks(len(sflow), 200_000):
                pb[sflow[s]] = cnn.predict(encode_seq(np.asarray(stok[s]), slen[s]),
                                           batch_size=8192, verbose=0)[:, 1]
            out["b_max"], out["b_mean"] = to_windows(pb, pf, pw, n_win)

            # view C, at the window, both families
            out["c_hgb"] = r3.Hgb(C, seed).fit(Xw[tr_w], yw[tr_w], None, None).predict(Xw)
            cm = r3.Mlp(C + [idx["gap_absent"], idx["ipt_absent"]], seed, log_cols, cfg)
            out["c_mlp"] = cm.fit(Xw[tr_w], yw[tr_w], Xw[va_w], yw[va_w]).predict(Xw)

            np.savez_compressed(os.path.join(VIEWS_DIR, f"fold{fold}_seed{seed}.npz"), **out)
            print(f"fold {fold} seed {seed:>4}: {len(tr):,} train flows, {len(s_tr):,} train "
                  f"sequences, MLP-A {ep_a} epochs, CNN-B {ep_b} epochs, {time.time()-t0:.0f}s",
                  flush=True)


# --------------------------------------------------------------------------- fuse
def lg(p):
    return np.log(np.clip(p, 1e-6, 1 - 1e-6) / (1 - np.clip(p, 1e-6, 1 - 1e-6)))


def meta_features(z, a_key, c_key, b_key="b"):
    """Six columns: A max and mean, B max and mean, B absent, C. Returns (matrix, column groups)."""
    b_abs = np.isnan(z[b_key + "_max"])
    a_abs = np.isnan(z[a_key + "_max"])
    cols = [np.where(a_abs, 0.0, lg(np.nan_to_num(z[a_key + "_max"], nan=0.5))),
            np.where(a_abs, 0.0, lg(np.nan_to_num(z[a_key + "_mean"], nan=0.5))),
            np.where(b_abs, 0.0, lg(np.nan_to_num(z[b_key + "_max"], nan=0.5))),
            np.where(b_abs, 0.0, lg(np.nan_to_num(z[b_key + "_mean"], nan=0.5))),
            b_abs.astype("float64"), lg(z[c_key])]
    return np.column_stack(cols), {"A": [0, 1], "B": [2, 3, 4], "C": [5]}


def fuse() -> None:
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"), columns=["y", "label", "fold", "late"])
    y_all, lab_all = W["y"].to_numpy("int64"), W["label"].to_numpy()
    res = {fam: [] for fam in FAMILIES}
    for path in sorted(glob.glob(os.path.join(VIEWS_DIR, "fold*_seed*.npz"))):
        fold, seed = (int(s) for s in os.path.basename(path)[4:-4].split("_seed"))
        z = dict(np.load(path))
        va = ((W.fold != fold) & W.late).to_numpy()
        te = (W.fold == fold).to_numpy()
        yva, yte, lte = y_all[va], y_all[te], lab_all[te]
        att, ben = np.flatnonzero(yte == 1), np.flatnonzero(yte == 0)
        for fam, (a_key, c_key) in FAMILIES.items():
            Z, groups = meta_features(z, a_key, c_key)
            Zva, Zte = Z[va], Z[te]
            cv = StratifiedKFold(5, shuffle=True, random_state=seed)

            def fit(cols):
                lr = LogisticRegression(C=1.0, class_weight="balanced", max_iter=5000)
                cf = cross_val_predict(lr, Zva[:, cols], yva, cv=cv, method="predict_proba")[:, 1]
                lr.fit(Zva[:, cols], yva)
                return lr, threshold_for_fpr(cf[yva == 0], BUDGET)

            allc = list(range(Z.shape[1]))
            lr, thr = fit(allc)
            rec = {"fold": fold, "seed": seed,
                   "meta": r1.summarise(yte, (lr.predict_proba(Zte)[:, 1] >= thr).astype(int), lte),
                   "coef": {n: float(c) for n, c in zip(
                       ("A max", "A mean", "B max", "B mean", "B absent", "C"), lr.coef_[0])},
                   "probe": {}}
            for v, cols in groups.items():
                m, t = fit(cols)
                rec[f"view_{v}"] = r1.summarise(
                    yte, (m.predict_proba(Zte[:, cols])[:, 1] >= t).astype(int), lte)
            rng = np.random.default_rng(1000 * fold + seed)
            for name in ("none", "A", "B", "AB", "C"):
                Zs = Zte.copy()
                if name != "none":
                    cols = sum((groups[v] for v in name), [])
                    Zs[np.ix_(att, cols)] = Zte[np.ix_(rng.choice(ben, size=len(att)), cols)]
                hit = lr.predict_proba(Zs[att])[:, 1] >= thr
                rec["probe"][name] = {"meta": float(hit.mean()),
                                      **{a: float(hit[lte[att] == a].mean()) for a in r1.ATTACKS}}
            res[fam].append(rec)

    # reference rows from the window-level form, same folds and seeds
    ref = {}
    for fam, tag in (("plan", "hgb"), ("network", "mlp")):
        p = os.path.join(r1.REPORTS, f"gotham_rung3_{tag}.json")
        ref[fam] = json.load(open(p, encoding="utf-8"))["runs"] if os.path.exists(p) else []

    def pooled(runs, key):
        seeds = sorted({r["seed"] for r in runs})
        out = []
        for s in seeds:
            c = {k: sum(r[key][k] for r in runs if r["seed"] == s) for k in ("tp", "fp", "fn", "tn")}
            rc, fp = c["tp"] / (c["tp"] + c["fn"]), c["fp"] / (c["fp"] + c["tn"])
            out.append((100 * (rc + 1 - fp) / 2, 100 * rc, 100 * fp))
        a = np.array(out)
        folds = sorted({r["fold"] for r in runs})
        worst = min(100 * np.mean([r[key]["balanced_accuracy"] for r in runs if r["fold"] == f])
                    for f in folds)
        return {"balanced_accuracy": a[:, 0].mean(), "recall": a[:, 1].mean(), "fpr": a[:, 2].mean(),
                "worst_fold": worst, "sd_over_seeds": a[:, 0].std()}

    md = ["# Gotham, ladder rung 3, per-flow form: each view at its own unit", "",
          "View A on flows, view B on packet sequences, view C on host windows; flow verdicts "
          "carried to every window in the flow's span and reduced to maximum and mean. Same "
          "42,505 windows, folds, seeds and 1% budget as every earlier rung. Percentages on "
          "held-out devices.", ""]
    for fam, runs in res.items():
        a_name = "boosted trees" if fam == "plan" else "AAD's MLP"
        md += [f"## Family '{fam}': {a_name} on views A and C, 1D-CNN on view B", "",
               "Pooled over the four folds, mean over seeds:", ""]
        rows = [{"model": "Rung 3, per-flow views, learned fusion", **pooled(runs, "meta")}]
        if ref[fam]:
            rows += [{"model": "Rung 3, window-level views (scripts/24)", **pooled(ref[fam], "meta")},
                     {"model": "one model on the shared vector (scripts/24)", **pooled(ref[fam], "shared")}]
        rows += [{"model": f"view {v} alone, per-flow form" if v != "C" else "view C alone",
                  **pooled(runs, f"view_{v}")} for v in ("A", "B", "C")]
        md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
               "Recall per attack class, rung 3 per-flow, per fold (mean over seeds):", ""]
        folds = sorted({r["fold"] for r in runs})
        pc = []
        for a in r1.ATTACKS:
            v = [100 * np.nanmean([r["meta"][f"recall_{a}"] for r in runs if r["fold"] == f]) for f in folds]
            pc.append({"class": a, **{f"fold {f}": x for f, x in zip(folds, v)}, "worst": min(v)})
        md += [pd.DataFrame(pc).round(2).to_markdown(index=False), "",
               "Meta-learner coefficients:", "",
               pd.DataFrame([r["coef"] for r in runs]).agg(["mean", "std"]).round(3).to_markdown(), "",
               "Probe, recall on attack windows after one view's verdict is replaced with a benign "
               "window's (an upper bound on a view-limited attacker, not a realizable attack):", ""]
        pr = []
        for name in ("none", "A", "B", "AB", "C"):
            row = {"view replaced": name,
                   "per-flow rung 3": 100 * np.mean([r["probe"][name]["meta"] for r in runs])}
            if ref[fam]:
                row["window-level rung 3"] = 100 * np.mean([r["probe"][name]["meta"] for r in ref[fam]])
                row["shared model"] = 100 * np.mean([r["probe"][name]["shared"] for r in ref[fam]])
            for a in r1.ATTACKS:
                row[a] = 100 * np.nanmean([r["probe"][name][a] for r in runs])
            pr.append(row)
        md += [pd.DataFrame(pr).round(2).to_markdown(index=False), "",
               "The class columns are the per-flow form's recall for that class.", ""]
    json.dump(res, open(os.path.join(r1.REPORTS, "gotham_rung3_flows.json"), "w", encoding="utf-8"), indent=1)
    open(os.path.join(r1.REPORTS, "gotham_rung3_flows.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n".join(md))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["prep", "views", "fuse"], required=True)
    ap.add_argument("--seeds", nargs="+", type=int, default=[42, 7, 2026])
    ap.add_argument("--folds", nargs="+", type=int, default=[0, 1, 2, 3])
    args = ap.parse_args()
    {"prep": prep, "views": lambda: views(args), "fuse": fuse}[args.stage]()
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
