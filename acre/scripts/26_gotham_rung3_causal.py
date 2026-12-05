"""Ladder rung 3, per-flow form, made causal.

scripts/25 scored every window a flow spanned with the flow's WHOLE-LIFE statistics
and its first 32 packets, so a window in the first minute of a long flow was judged
with packets that arrived later. A detector that decides each window as it closes
cannot do that. This script reads the extractor's causal records instead
(src/acre/extract/gotham.py, 'CAUSAL VIEWS'):

  view A  one row per flow per window it was active in, with its statistics as they
          stood at the END of that window (snaps/ for intermediate windows, the flow
          row itself for its last), and the label as it stood then
  view B  the same rows, each with the flow's token sequence CUT to the packets seen
          by the end of that window (token_window)
  view C  the host-window model, unchanged and already causal; its scores are taken
          from scripts/25's run so that only A and B differ between the two scripts

Attribution changes with it, and fixes the second caveat of scripts/25. A row is
credited to the initiator's window if the initiator sent a packet in that window, and
to the responder's if the responder did, so a flow no longer counts for windows in
which it carried nothing.

Stages, as in scripts/25:
  --stage prep    build the causal rows, pairs and sequence cuts
  --stage views   train views A and B on the causal rows, per fold
  --stage fuse    meta-learner, evaluation, probe, and the comparison with scripts/25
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
_spec = importlib.util.spec_from_file_location("rung3_flows", os.path.join(HERE, "25_gotham_rung3_flows.py"))
f25 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(f25)
r1 = f25.r1
from acre.evaluate import threshold_for_fpr  # noqa: E402
from acre.extract.gotham import TRAIN_EXCLUDED  # noqa: E402

OUT = f25.OUT
FV = os.path.join(OUT, "flowviews_causal")
VIEWS_DIR = os.path.join(f25.ROOT, "artifacts", "models", "gotham_rung3_causal")
NONCAUSAL_DIR = f25.VIEWS_DIR
FEATS = f25.FLOW_FEATS
BUDGET = f25.BUDGET


# --------------------------------------------------------------------------- prep
def read_device(dev: str, out: str = None):
    """One device's extracted flows, snapshots and sequences, as prep reads them."""
    out = out or OUT
    f = pd.read_parquet(os.path.join(out, "flows", dev + ".parquet"),
                        columns=["flow_id", "scenario", "proto", "meta_src", "meta_dst",
                                 "window", "last_window", "last_fwd", "last_bwd",
                                 "label"] + FEATS)
    s = pd.read_parquet(os.path.join(out, "snaps", dev + ".parquet"))
    with np.load(os.path.join(out, "seqs", dev + ".npz")) as z:
        seqz = {k: z[k] for k in ("flow_id", "tokens", "token_window")}
    return f, s, seqz


def device_rows(dev, f, s, seqz, wd, fold_id, cut):
    """The causal rows of one device: each flow as it stood at the end of every window it
    carried a packet in. ``wd`` holds the device's windows (meta_host, window, row), ``cut``
    maps (device, scenario) to its validation cut. Indices in pair_row and row_seq are
    local to the device; prep offsets them."""
    snap_cols = ["flow_id", "window", "fwd_in_window", "bwd_in_window", "label"] + FEATS
    # a device with no flow crossing a window boundary has an empty file, and files
    # written before the extractor fixed its empty schema lack the joined columns
    s = s[snap_cols] if len(s) else pd.DataFrame({c: [] for c in snap_cols})
    # one table of causal rows: intermediate snapshots, then each flow's final record
    fin = pd.DataFrame({"flow_id": f["flow_id"], "window": f["last_window"],
                        "fwd": f["last_fwd"], "bwd": f["last_bwd"], "label": f["label"],
                        **{c: f[c] for c in FEATS}})
    mid = pd.DataFrame({"flow_id": s["flow_id"], "window": s["window"],
                        "fwd": s["fwd_in_window"], "bwd": s["bwd_in_window"],
                        "label": s["label"], **{c: s[c] for c in FEATS}})
    R = pd.concat([mid, fin], ignore_index=True)
    meta = f.set_index("flow_id")[["scenario", "proto", "meta_src", "meta_dst", "window"]]
    R = R.join(meta.rename(columns={"window": "w0"}), on="flow_id")
    n = len(R)

    X = np.empty((n, len(FEATS) + len(f25.PROTOS)), dtype="float32")
    X[:, :len(FEATS)] = R[FEATS].to_numpy("float32")
    for j, code in enumerate(f25.PROTOS):
        X[:, len(FEATS) + j] = R["proto"].to_numpy() == code
    lab = R["label"].to_numpy()
    c = np.array([cut.get((dev, sc), np.inf) for sc in R["scenario"].to_numpy()])
    out = {"XA": X, "row_y": (lab != "Benign").astype("int8"),
           "row_use": ~np.isin(lab, TRAIN_EXCLUDED), "row_ddos": lab == "DDoS",
           "row_fold": np.full(n, fold_id, dtype="int8"),
           "row_late": R["window"].to_numpy() > c,
           "row_kind": np.r_[np.zeros(len(mid), "int8"), np.ones(len(fin), "int8")],
           "n_mid": len(mid), "n_fin": len(fin)}

    # credit each row to the hosts that sent a packet in that window
    pr, pw = [], []
    for host_col, active in (("meta_src", R["fwd"].to_numpy() > 0),
                             ("meta_dst", R["bwd"].to_numpy() > 0)):
        p = pd.DataFrame({"r": np.flatnonzero(active),
                          "meta_host": R[host_col].to_numpy()[active],
                          "window": R["window"].to_numpy()[active]})
        p = p.merge(wd, on=["meta_host", "window"], how="inner")
        pr.append(p["r"].to_numpy().astype("int32"))
        pw.append(p["row"].to_numpy("int32"))
    out["pair_row"], out["pair_win"] = pr, pw

    # each row's sequence, cut to the tokens seen by the end of its window
    ids, tok, tw = seqz["flow_id"], seqz["tokens"], seqz["token_window"]
    spos = pd.Series(np.arange(len(ids)), index=ids)
    si = spos.reindex(R["flow_id"].to_numpy()).to_numpy()
    has = ~np.isnan(si)
    rs = np.full(n, -1, dtype="int64")
    rs[has] = si[has].astype("int64")
    rc = np.zeros(n, dtype="uint8")
    if has.any():
        offs = tw[si[has].astype("int64")]                       # (k, 32)
        lim = (R["window"].to_numpy() - R["w0"].to_numpy())[has][:, None]
        rc[has] = ((offs >= 0) & (offs <= lim)).sum(axis=1).astype("uint8")
    out["row_seq"], out["row_cut"], out["seq_tok"] = rs, rc, tok.astype("uint8")
    return out


def prep(fv: str = None) -> None:
    fv = fv or FV
    os.makedirs(fv, exist_ok=True)
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"),
                        columns=["device", "scenario", "meta_host", "window", "fold"])
    W["row"] = np.arange(len(W), dtype="int32")
    cut = {k: np.quantile(g["window"].to_numpy(), 0.8)
           for k, g in W.groupby(["device", "scenario"])}
    fold_of = W.drop_duplicates("device").set_index("device")["fold"].to_dict()

    keys = ("XA", "row_y", "row_use", "row_ddos", "row_fold", "row_late", "row_kind")
    parts = {k: [] for k in keys + ("pair_row", "pair_win", "row_seq", "row_cut", "seq_tok")}
    seq_base, rbase = 0, 0
    stats = {"final": 0, "intermediate": 0}
    for path in sorted(glob.glob(os.path.join(OUT, "flows", "*.parquet"))):
        dev = os.path.basename(path)[:-8]
        if dev not in fold_of:
            continue
        f, s, seqz = read_device(dev)
        d = device_rows(dev, f, s, seqz, W[W["device"] == dev][["meta_host", "window", "row"]],
                        fold_of[dev], cut)
        stats["intermediate"] += d["n_mid"]
        stats["final"] += d["n_fin"]
        for k in keys:
            parts[k].append(d[k])
        for r, w in zip(d["pair_row"], d["pair_win"]):
            parts["pair_row"].append(r + rbase)
            parts["pair_win"].append(w)
        rs = d["row_seq"].copy()
        rs[rs >= 0] += seq_base
        parts["row_seq"].append(rs)
        parts["row_cut"].append(d["row_cut"])
        parts["seq_tok"].append(d["seq_tok"])
        seq_base += len(d["seq_tok"])
        rbase += len(d["XA"])

    def save(name, part):
        a = np.concatenate(part)
        np.save(os.path.join(fv, name + ".npy"), a)
        return a
    XA = save("XA", parts["XA"])
    for name in ("row_y", "row_use", "row_ddos", "row_fold", "row_late", "row_kind", "seq_tok"):
        save(name, parts[name])
    pr, pw = save("pair_row", parts["pair_row"]), save("pair_win", parts["pair_win"])
    rs, rc = save("row_seq", parts["row_seq"]), save("row_cut", parts["row_cut"])
    cov_a = np.zeros(len(W), bool)
    cov_a[pw] = True
    cov_b = np.zeros(len(W), bool)
    cov_b[pw[rs[pr] >= 0]] = True
    has = rs >= 0
    full = np.zeros(len(rs), bool)
    print(f"{len(XA):,} causal rows ({stats['intermediate']:,} intermediate, {stats['final']:,} "
          f"final), {len(pr):,} row-window pairs")
    print(f"windows with a view A verdict: {100 * cov_a.mean():.2f}%   "
          f"with a view B verdict: {100 * cov_b.mean():.2f}%")
    print(f"rows with a sequence: {has.sum():,}; of those cut short of the full sequence: "
          f"{int((rc[has] < 32).sum()):,} rows have under 32 tokens by their window")


# -------------------------------------------------------------------------- views
def encode_cut(tok, cut):
    """encode_seq, with every token past the cut zeroed, so nothing after the window leaks."""
    X = f25.encode_seq(tok, cut)
    X *= X[:, :, 8:9]
    return X


def views(args) -> None:
    import yaml
    from tensorflow import keras
    from acre.models.base import set_seeds
    cfg = yaml.safe_load(open(os.path.join(f25.ROOT, "config", "models.yaml"), encoding="utf-8"))
    os.makedirs(VIEWS_DIR, exist_ok=True)
    g = lambda n: np.load(os.path.join(FV, n + ".npy"), mmap_mode="r")  # noqa: E731
    XA = g("XA")
    ry, use, ddos = np.asarray(g("row_y")), np.asarray(g("row_use")), np.asarray(g("row_ddos"))
    rfold, rlate = np.asarray(g("row_fold")), np.asarray(g("row_late"))
    pr, pw = np.asarray(g("pair_row")), np.asarray(g("pair_win"))
    rseq, rcut, stok = np.asarray(g("row_seq")), np.asarray(g("row_cut")), g("seq_tok")
    n_win = len(pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"), columns=["y"]))
    n_row = len(ry)
    seq_rows = np.flatnonzero(rseq >= 0)

    for fold in args.folds:
        for seed in args.seeds:
            t0 = time.time()
            rng = np.random.default_rng(100 * fold + seed)
            tr = f25.capped((rfold != fold) & ~rlate & use, ddos, f25.DDOS_CAP, rng)
            va = f25.capped((rfold != fold) & rlate & use, ddos, f25.DDOS_CAP_VAL, rng)
            Xtr, ytr, Xva, yva = np.asarray(XA[tr]), ry[tr], np.asarray(XA[va]), ry[va]
            out = {}

            hgb = HistGradientBoostingClassifier(class_weight="balanced", random_state=seed).fit(Xtr, ytr)
            pa = np.empty(n_row, dtype="float64")
            for s in f25.chunks(n_row, 2_000_000):
                pa[s] = hgb.predict_proba(np.asarray(XA[s]))[:, 1]
            out["a_hgb_max"], out["a_hgb_mean"] = f25.to_windows(pa, pr, pw, n_win)

            T = Xtr.astype("float64")
            T[:, :f25.N_LOG] = np.log1p(np.abs(T[:, :f25.N_LOG]))
            lo, hi = T.min(axis=0), T.max(axis=0)
            span = np.where(hi > lo, hi - lo, 1.0)
            set_seeds(seed)
            mlp = r1.BUILDERS["mlp"](n_features=Xtr.shape[1], **cfg["models"]["mlp"])
            ep_a = f25.fit_keras(mlp, f25.scale_flows(Xtr, lo, span), ytr,
                                 f25.scale_flows(Xva, lo, span), yva, seed, 256)
            for s in f25.chunks(n_row, 1_000_000):
                pa[s] = mlp.predict(f25.scale_flows(np.asarray(XA[s]), lo, span),
                                    batch_size=65536, verbose=0)[:, 1]
            out["a_mlp_max"], out["a_mlp_mean"] = f25.to_windows(pa, pr, pw, n_win)

            in_tr = np.zeros(n_row, bool); in_tr[tr] = True
            in_va = np.zeros(n_row, bool); in_va[va] = True
            b_tr, b_va = seq_rows[in_tr[seq_rows]], seq_rows[in_va[seq_rows]]
            set_seeds(seed)
            inp = keras.Input(shape=(32, 9))
            x = keras.layers.Conv1D(64, 3, padding="same", activation="relu")(inp)
            x = keras.layers.MaxPooling1D(2)(x)
            x = keras.layers.Conv1D(128, 3, padding="same", activation="relu")(x)
            x = keras.layers.GlobalMaxPooling1D()(x)
            x = keras.layers.Dense(64, activation="relu")(x)
            x = keras.layers.Dropout(0.2)(x)
            cnn = keras.Model(inp, keras.layers.Dense(2, activation="softmax")(x))
            ep_b = f25.fit_keras(cnn, encode_cut(np.asarray(stok[rseq[b_tr]]), rcut[b_tr]), ry[b_tr],
                                 encode_cut(np.asarray(stok[rseq[b_va]]), rcut[b_va]), ry[b_va],
                                 seed, 256)
            pb = np.full(n_row, np.nan)
            for s in f25.chunks(len(seq_rows), 200_000):
                rows = seq_rows[s]
                pb[rows] = cnn.predict(encode_cut(np.asarray(stok[rseq[rows]]), rcut[rows]),
                                       batch_size=8192, verbose=0)[:, 1]
            out["b_max"], out["b_mean"] = f25.to_windows(pb, pr, pw, n_win)

            # view C is unchanged and causal: reuse scripts/25's scores for this fold and seed
            prev = np.load(os.path.join(NONCAUSAL_DIR, f"fold{fold}_seed{seed}.npz"))
            out["c_hgb"], out["c_mlp"] = prev["c_hgb"], prev["c_mlp"]

            np.savez_compressed(os.path.join(VIEWS_DIR, f"fold{fold}_seed{seed}.npz"), **out)
            print(f"fold {fold} seed {seed:>4}: {len(tr):,} train rows, {len(b_tr):,} train "
                  f"sequences, MLP-A {ep_a} epochs, CNN-B {ep_b} epochs, {time.time()-t0:.0f}s",
                  flush=True)


# --------------------------------------------------------------------------- fuse
def evaluate(views_dir: str, families: dict | None = None) -> dict:
    families = families or f25.FAMILIES
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"), columns=["y", "label", "fold", "late"])
    y_all, lab_all = W["y"].to_numpy("int64"), W["label"].to_numpy()
    res = {fam: [] for fam in families}
    for path in sorted(glob.glob(os.path.join(views_dir, "fold*_seed*.npz"))):
        if not os.path.basename(path)[:-4].split("_seed")[1].isdigit():
            continue                                   # a single view's partial output
        fold, seed = (int(s) for s in os.path.basename(path)[4:-4].split("_seed"))
        z = dict(np.load(path))
        va = ((W.fold != fold) & W.late).to_numpy()
        te = (W.fold == fold).to_numpy()
        yva, yte, lte = y_all[va], y_all[te], lab_all[te]
        att, ben = np.flatnonzero(yte == 1), np.flatnonzero(yte == 0)
        for fam, (a_key, c_key) in families.items():
            Z, groups = f25.meta_features(z, a_key, c_key, f25.B_KEY.get(fam, "b"))
            Zva, Zte = Z[va], Z[te]
            cv = StratifiedKFold(5, shuffle=True, random_state=seed)

            def fit(cols):
                lr = LogisticRegression(C=1.0, class_weight="balanced", max_iter=5000)
                cf = cross_val_predict(lr, Zva[:, cols], yva, cv=cv, method="predict_proba")[:, 1]
                lr.fit(Zva[:, cols], yva)
                return lr, threshold_for_fpr(cf[yva == 0], BUDGET)

            lr, thr = fit(list(range(Z.shape[1])))
            rec = {"fold": fold, "seed": seed,
                   "meta": r1.summarise(yte, (lr.predict_proba(Zte)[:, 1] >= thr).astype(int), lte),
                   "probe": {}}
            for v, cols in groups.items():
                m, t = fit(cols)
                rec[f"view_{v}"] = r1.summarise(yte, (m.predict_proba(Zte[:, cols])[:, 1] >= t).astype(int), lte)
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
    return res


def pooled(runs, key):
    seeds = sorted({r["seed"] for r in runs})
    out = []
    for s in seeds:
        c = {k: sum(r[key][k] for r in runs if r["seed"] == s) for k in ("tp", "fp", "fn", "tn")}
        rc, fp = c["tp"] / (c["tp"] + c["fn"]), c["fp"] / (c["fp"] + c["tn"])
        out.append((100 * (rc + 1 - fp) / 2, 100 * rc, 100 * fp))
    a = np.array(out)
    folds = sorted({r["fold"] for r in runs})
    worst = min(100 * np.mean([r[key]["balanced_accuracy"] for r in runs if r["fold"] == f]) for f in folds)
    return {"balanced_accuracy": a[:, 0].mean(), "recall": a[:, 1].mean(), "fpr": a[:, 2].mean(),
            "worst_fold": worst, "sd_over_seeds": a[:, 0].std()}


def fuse() -> None:
    causal = evaluate(VIEWS_DIR)
    noncausal = json.load(open(os.path.join(r1.REPORTS, "gotham_rung3_flows.json"), encoding="utf-8"))
    md = ["# Gotham, ladder rung 3, per-flow form, causal", "",
          "Views A and B read each flow as it stood at the end of each window it was active "
          "in, and each window is credited only with the flows its host sent packets in. "
          "View C is unchanged. Compared with the non-causal per-flow form of scripts/25 on "
          "the same windows, folds, seeds and 1% budget. Percentages on held-out devices.", ""]
    for fam, runs in causal.items():
        old = noncausal[fam]
        a_name = "boosted trees" if fam == "plan" else "AAD's MLP"
        md += [f"## Family '{fam}': {a_name} on views A and C, 1D-CNN on view B", "",
               "Pooled over the four folds, mean over seeds:", ""]
        rows = []
        for key, title in (("meta", "rung 3 per-flow"), ("view_A", "view A alone"),
                           ("view_B", "view B alone"), ("view_C", "view C alone")):
            c, o = pooled(runs, key), pooled(old, key)
            rows.append({"model": title, "causal": c["balanced_accuracy"],
                         "non-causal": o["balanced_accuracy"],
                         "change": c["balanced_accuracy"] - o["balanced_accuracy"],
                         "causal worst fold": c["worst_fold"], "causal FPR": c["fpr"]})
        md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
               "Recall per attack class, rung 3, causal against non-causal (mean of folds and seeds):", ""]
        pc = []
        for a in r1.ATTACKS:
            folds = sorted({r["fold"] for r in runs})
            cv_ = [100 * np.nanmean([r["meta"][f"recall_{a}"] for r in runs if r["fold"] == f]) for f in folds]
            ov_ = [100 * np.nanmean([r["meta"][f"recall_{a}"] for r in old if r["fold"] == f]) for f in folds]
            pc.append({"class": a, "causal mean": np.mean(cv_), "causal worst fold": min(cv_),
                       "non-causal mean": np.mean(ov_), "non-causal worst fold": min(ov_)})
        md += [pd.DataFrame(pc).round(2).to_markdown(index=False), "",
               "Probe, recall on attack windows after one view's verdict is replaced with a benign "
               "window's (an upper bound on a view-limited attacker, not a realizable attack):", ""]
        pr = []
        for name in ("none", "A", "B", "AB", "C"):
            pr.append({"view replaced": name,
                       "causal": 100 * np.mean([r["probe"][name]["meta"] for r in runs]),
                       "non-causal": 100 * np.mean([r["probe"][name]["meta"] for r in old]),
                       "causal C2": 100 * np.nanmean([r["probe"][name]["C2"] for r in runs]),
                       "non-causal C2": 100 * np.nanmean([r["probe"][name]["C2"] for r in old])})
        md += [pd.DataFrame(pr).round(2).to_markdown(index=False), ""]
    json.dump(causal, open(os.path.join(r1.REPORTS, "gotham_rung3_causal.json"), "w", encoding="utf-8"), indent=1)
    open(os.path.join(r1.REPORTS, "gotham_rung3_causal.md"), "w", encoding="utf-8").write("\n".join(md))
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
