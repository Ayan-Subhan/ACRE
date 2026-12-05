"""The three views with the models the first plan named for them.

The plan of Oct 28 and plan section 4.2 gave each view a model:

  view A  flow statistics            LightGBM
  view B  first 32 packets           a small Transformer
  view C  host behavior per window   a graph neural network

Rungs 3 to 5 were first run with stand-ins: scikit-learn's boosted trees for LightGBM,
a 1D-CNN for the Transformer, and a tabular model on view C. This script trains the
named models on exactly the rows scripts/26 used (same causal rows, same folds, same
seeds, same DDoS cap, same early-stopping rows), so that the model is the only thing
that differs between the two sets of view outputs.

  --stage graph   build the host graph view C's GNN reads (once)
  --stage views   train the chosen views for some folds and seeds
  --stage merge   join the three views with the earlier outputs, one file per run
  --stage rung3   the learned rule of rung 3 on the new views, for the ladder tables

THE GRAPH (decided by the project owner, 2026-11-17): one graph per network minute,
with a link to the previous minute. All 78 captures run at the same time on one
network, so the same address is seen from several capture points in the same minute.
A node is one decision unit, (capture, host, minute), exactly the 42,505 windows every
rung is scored on, carrying view C's host features and nothing from views A or B.
Three kinds of edge, each with its own weights in the network:

  talk   two hosts in one capture that exchanged a packet in that minute
  same   the same address in the same minute, seen from another capture
  prev   the same host in the same capture one minute earlier (directed forward in
         time, so no node reads anything later than its own minute)

The folds hold devices out, and a shared server links captures of train and test
devices. For each fold every 'same' edge between a training capture and a test capture
is dropped, so the test graph is built from test devices alone and no message crosses
the split.

Outputs go to artifacts/models/gotham_views_firstplan/. Each run also saves the
fitted model (LightGBM text file, network weights) so that a later attack script can
load it without retraining.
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

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("rung3_causal", os.path.join(HERE, "26_gotham_rung3_causal.py"))
c26 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(c26)
f25, r1 = c26.f25, c26.r1

OUT, FV = c26.OUT, c26.FV
VIEWS_DIR = os.path.join(f25.ROOT, "artifacts", "models", "gotham_views_firstplan")
KEYS = {"a": ("a_lgbm_max", "a_lgbm_mean"), "b": ("b_tf_max", "b_tf_mean"), "c": ("c_gnn",)}
# ablation outputs carried into the merged file under their own key
ABLATIONS = {"c_nosame": "c_gnn_nosame", "c_noprev": "c_gnn_noprev",
             "c_notalk_nosame_noprev": "c_gnn_noedges"}
SEQ_LEN, SEQ_DIM = 32, 9


# ------------------------------------------------------------------------- view A
def fit_lightgbm(Xtr, ytr, Xva, yva, seed, threads):
    """LightGBM on raw flow statistics. Trees need no scaling. Rounds are chosen by
    early stopping on the same late-in-capture rows the networks stop on."""
    import lightgbm as lgb
    m = lgb.LGBMClassifier(n_estimators=2000, learning_rate=0.05, num_leaves=31,
                           class_weight="balanced", random_state=seed, n_jobs=threads,
                           verbose=-1)
    m.fit(Xtr, ytr, eval_set=[(Xva, yva)], eval_metric="binary_logloss",
          callbacks=[lgb.early_stopping(50, verbose=False)])
    return m


# ------------------------------------------------------------------------- view B
def build_transformer(d=64, heads=4, layers=2, ff=128, drop=0.1):
    """A small Transformer encoder over the 32 packet tokens.

    Input is scripts/25's encoding, (32, 9): direction, size bin, six TCP flag bits,
    and a last channel that is 1 where a packet exists. That channel is the padding
    mask: attention ignores absent packets and the pooled vector averages present ones.
    """
    import tensorflow as tf
    from tensorflow import keras
    L = keras.layers

    class AddPosition(L.Layer):
        def build(self, shape):
            self.pos = self.add_weight(name="pos", shape=(shape[1], shape[2]),
                                       initializer="random_normal")

        def call(self, x):
            return x + self.pos

    inp = keras.Input(shape=(SEQ_LEN, SEQ_DIM))
    present = L.Lambda(lambda t: t[:, :, SEQ_DIM - 1] > 0.5)(inp)                 # (B, 32)
    att_mask = L.Lambda(lambda m: tf.tile(m[:, None, :], [1, SEQ_LEN, 1]))(present)
    x = AddPosition()(L.Dense(d)(inp))
    for _ in range(layers):
        h = L.LayerNormalization(epsilon=1e-6)(x)
        h = L.MultiHeadAttention(num_heads=heads, key_dim=d // heads, dropout=drop)(
            h, h, attention_mask=att_mask)
        x = x + L.Dropout(drop)(h)
        h = L.LayerNormalization(epsilon=1e-6)(x)
        h = L.Dense(d)(L.Dense(ff, activation="relu")(h))
        x = x + L.Dropout(drop)(h)
    x = L.LayerNormalization(epsilon=1e-6)(x)

    def pool(args):
        v, m = args
        w = tf.cast(m, v.dtype)[:, :, None]
        return tf.reduce_sum(v * w, axis=1) / tf.maximum(tf.reduce_sum(w, axis=1), 1.0)
    x = L.Lambda(pool)([x, present])
    x = L.Dropout(0.2)(L.Dense(64, activation="relu")(x))
    return keras.Model(inp, L.Dense(2, activation="softmax")(x))


# ------------------------------------------------------------------------- view C
GRAPH = os.path.join(OUT, "graph_firstplan.npz")
RELATIONS = ("talk", "same", "prev")


def build_graph() -> None:
    """Edge lists over the 42,505 window nodes, saved as (receiver, sender) pairs."""
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"),
                        columns=["device", "scenario", "meta_host", "window"])
    W["node"] = np.arange(len(W), dtype="int64")
    assert not W.duplicated(["device", "meta_host", "window"]).any()

    # talk: both ends of a flow that carried a packet in that minute, within one capture
    talk = []
    for dev, wd in W.groupby("device"):
        f = pd.read_parquet(os.path.join(OUT, "flows", dev + ".parquet"),
                            columns=["flow_id", "meta_src", "meta_dst", "last_window",
                                     "last_fwd", "last_bwd"])
        s = pd.read_parquet(os.path.join(OUT, "snaps", dev + ".parquet"))
        rows = [f.loc[(f["last_fwd"] + f["last_bwd"]) > 0, ["meta_src", "meta_dst", "last_window"]]
                .rename(columns={"last_window": "window"})]
        if len(s):
            s = s.loc[(s["fwd_in_window"] + s["bwd_in_window"]) > 0, ["flow_id", "window"]]
            rows.append(s.join(f.set_index("flow_id")[["meta_src", "meta_dst"]], on="flow_id")
                        [["meta_src", "meta_dst", "window"]])
        e = pd.concat(rows, ignore_index=True).drop_duplicates()
        e = e[e["meta_src"] != e["meta_dst"]]
        key = wd[["meta_host", "window", "node"]]
        e = (e.merge(key.rename(columns={"meta_host": "meta_src", "node": "u"}), on=["meta_src", "window"])
              .merge(key.rename(columns={"meta_host": "meta_dst", "node": "v"}), on=["meta_dst", "window"]))
        talk.append(e[["u", "v"]].to_numpy("int64"))
    talk = np.concatenate(talk)
    talk = np.unique(np.concatenate([talk, talk[:, ::-1]]), axis=0)

    # same: one address, one minute, several captures
    same = []
    for _, g in W.groupby(["scenario", "window", "meta_host"])["node"]:
        if len(g) > 1:
            n = g.to_numpy()
            a, b = np.meshgrid(n, n, indexing="ij")
            same.append(np.column_stack([a.ravel(), b.ravel()])[a.ravel() != b.ravel()])
    same = np.concatenate(same)

    # prev: receiver is the node, sender is itself one minute earlier
    P = W.assign(window=W["window"] + 1).rename(columns={"node": "sender"})
    prev = W.merge(P[["device", "meta_host", "window", "sender"]],
                   on=["device", "meta_host", "window"])[["node", "sender"]].to_numpy("int64")

    np.savez_compressed(GRAPH, talk=talk, same=same, prev=prev)
    n = len(W)
    for name, e in (("talk", talk), ("same", same), ("prev", prev)):
        print(f"{name}: {len(e):,} directed edges, {100 * len(np.unique(e[:, 0])) / n:.1f}% of "
              f"nodes receive one")


def adjacency(edges, side, n):
    """Row-normalised sparse matrix (a mean over senders), without edges that cross
    the split. `side` is True for nodes of the held-out devices."""
    import tensorflow as tf
    e = edges[side[edges[:, 0]] == side[edges[:, 1]]]
    e = e[np.lexsort((e[:, 1], e[:, 0]))]
    deg = np.bincount(e[:, 0], minlength=n).astype("float32")
    return tf.sparse.SparseTensor(e, 1.0 / deg[e[:, 0]], (n, n)), int(len(e))


def build_gnn(n_rel=len(RELATIONS), hidden=64, layers=2, drop=0.2):
    """A relational GraphSAGE: each layer adds the node's own state to the mean state of
    its neighbours under each kind of edge, with separate weights per kind."""
    import tensorflow as tf
    from tensorflow import keras

    class RelSage(keras.Model):
        def __init__(self):
            super().__init__()
            self.own = [keras.layers.Dense(hidden) for _ in range(layers)]
            self.rel = [[keras.layers.Dense(hidden, use_bias=False) for _ in range(n_rel)]
                        for _ in range(layers)]
            self.drop = keras.layers.Dropout(drop)
            self.head = keras.layers.Dense(2)

        def call(self, x, adjs, training=False):
            h = x
            for own, rels in zip(self.own, self.rel):
                z = own(h)
                for lin, A in zip(rels, adjs):
                    z += lin(tf.sparse.sparse_dense_matmul(A, h))
                h = self.drop(tf.nn.relu(z), training=training)
            return self.head(h)                                   # logits
    return RelSage()


def fit_gnn(model, X, adjs, y, tr, va, max_epochs=800, patience=40, lr=5e-3):
    """Full-batch training on the training nodes, stopped on the validation nodes'
    loss. Returns the epoch whose weights were kept."""
    import tensorflow as tf
    X = tf.constant(X)
    y1h = tf.one_hot(y, 2)
    cw = np.array([len(tr) / (2 * max(1, (y[tr] == 0).sum())),
                   len(tr) / (2 * max(1, (y[tr] == 1).sum()))])
    w_tr = tf.constant(cw[y[tr]], dtype="float32")
    tr_i, va_i = tf.constant(tr), tf.constant(va)
    loss_fn = tf.keras.losses.CategoricalCrossentropy(from_logits=True, reduction="none")
    opt = tf.keras.optimizers.Adam(lr)

    @tf.function
    def step():
        with tf.GradientTape() as tape:
            out = model(X, adjs, training=True)
            loss = (tf.reduce_sum(loss_fn(tf.gather(y1h, tr_i), tf.gather(out, tr_i)) * w_tr)
                    / tf.reduce_sum(w_tr))
        grads = tape.gradient(loss, model.trainable_variables)
        opt.apply_gradients(zip(grads, model.trainable_variables))
        return loss

    @tf.function
    def val_loss():
        out = model(X, adjs, training=False)
        return tf.reduce_mean(loss_fn(tf.gather(y1h, va_i), tf.gather(out, va_i)))

    best, best_w, best_ep = np.inf, None, 0
    for ep in range(1, max_epochs + 1):
        step()
        v = float(val_loss())
        if v < best - 1e-5:
            best, best_w, best_ep = v, model.get_weights(), ep
        elif ep - best_ep >= patience:
            break
    model.set_weights(best_w)
    return best_ep


def gnn_view(args, drop_relations=()) -> None:
    import tensorflow as tf
    from acre.models.base import set_seeds
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"))
    feats = json.load(open(os.path.join(OUT, "windows_rung1_features.json"), encoding="utf-8"))
    idx = {f: i for i, f in enumerate(feats)}
    # the same 13 inputs as the tabular network on view C: 11 host features, 2 absence flags
    cols = list(range(11)) + [idx["gap_absent"], idx["ipt_absent"]]
    log_cols = np.array([not f.startswith(r1.NO_LOG) for f in feats])[cols]
    Xw, y = W[feats].to_numpy("float32")[:, cols], W["y"].to_numpy("int64")
    edges = np.load(GRAPH)
    n = len(W)
    tag = "".join("_no" + r for r in drop_relations)
    for fold in args.folds:
        side = (W.fold == fold).to_numpy()
        tr = np.flatnonzero(((W.fold != fold) & ~W.late).to_numpy())
        va = np.flatnonzero(((W.fold != fold) & W.late).to_numpy())
        X = r1.scale(Xw[tr], [Xw], log_cols)[1][0]
        adjs, kept = [], {}
        for r in RELATIONS:
            e = edges[r] if r not in drop_relations else np.zeros((0, 2), "int64")
            A, kept[r] = adjacency(e, side, n)
            adjs.append(A)
        for seed in args.seeds:
            t0 = time.time()
            set_seeds(seed)
            gnn = build_gnn()
            ep = fit_gnn(gnn, X, adjs, y, tr, va)
            p = tf.nn.softmax(gnn(tf.constant(X), adjs, training=False))[:, 1].numpy().astype("float64")
            stem = os.path.join(VIEWS_DIR, f"fold{fold}_seed{seed}")
            np.savez_compressed(stem + f"_c{tag}.npz", c_gnn=p)
            if not tag:
                gnn.save_weights(stem + "_c_gnn.weights.h5")
            print(f"fold {fold} seed {seed:>4} view C{tag}: {len(tr):,} train nodes, edges kept "
                  f"{kept}, GNN {gnn.count_params():,} weights, epoch {ep}, {time.time()-t0:.0f}s",
                  flush=True)


def score_sequences(model, stok, seq, cut):
    """Attack probability of each (sequence, cut) pair. Flood flows repeat the same
    few packet patterns millions of times, so each distinct input is scored once."""
    keep = np.arange(SEQ_LEN)[None, :, None] < cut[:, None, None]
    out = np.empty(len(seq), dtype="float64")
    for s in f25.chunks(len(seq), 400_000):
        tok = np.asarray(stok[seq[s]]) * keep[s]
        key = np.ascontiguousarray(np.concatenate([tok.reshape(len(tok), -1),
                                                   cut[s, None]], axis=1).astype("uint8"))
        _, first, inv = np.unique(key.view([("", key.dtype)] * key.shape[1]),
                                  return_index=True, return_inverse=True)
        p = model.predict(c26.encode_cut(tok[first], cut[s][first]), batch_size=4096, verbose=0)[:, 1]
        out[s] = p[inv.ravel()]
    return out


# -------------------------------------------------------------------------- views
def views(args) -> None:
    import tensorflow as tf
    from acre.models.base import set_seeds
    tf.config.threading.set_intra_op_parallelism_threads(args.threads)
    tf.config.threading.set_inter_op_parallelism_threads(2)
    os.makedirs(VIEWS_DIR, exist_ok=True)
    if "c" in args.views:
        gnn_view(args, tuple(args.drop_relations))
    if not {"a", "b"} & set(args.views):
        return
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
            stem = os.path.join(VIEWS_DIR, f"fold{fold}_seed{seed}")
            # the same draws, in the same order, as scripts/26: identical rows
            rng = np.random.default_rng(100 * fold + seed)
            tr = f25.capped((rfold != fold) & ~rlate & use, ddos, f25.DDOS_CAP, rng)
            va = f25.capped((rfold != fold) & rlate & use, ddos, f25.DDOS_CAP_VAL, rng)

            if "a" in args.views:
                t0 = time.time()
                m = fit_lightgbm(np.asarray(XA[tr]), ry[tr], np.asarray(XA[va]), ry[va],
                                 seed, args.threads)
                pa = np.empty(n_row, dtype="float64")
                for s in f25.chunks(n_row, 2_000_000):
                    pa[s] = m.predict_proba(np.asarray(XA[s]))[:, 1]
                mx, mn = f25.to_windows(pa, pr, pw, n_win)
                np.savez_compressed(stem + "_a.npz", a_lgbm_max=mx, a_lgbm_mean=mn)
                m.booster_.save_model(stem + "_a_lgbm.txt")
                print(f"fold {fold} seed {seed:>4} view A: {len(tr):,} train rows, LightGBM "
                      f"{m.best_iteration_} rounds, {time.time()-t0:.0f}s", flush=True)

            if "b" in args.views:
                t0 = time.time()
                in_tr = np.zeros(n_row, bool); in_tr[tr] = True
                in_va = np.zeros(n_row, bool); in_va[va] = True
                b_tr, b_va = seq_rows[in_tr[seq_rows]], seq_rows[in_va[seq_rows]]
                set_seeds(seed)
                tfm = build_transformer()
                ep = f25.fit_keras(tfm, c26.encode_cut(np.asarray(stok[rseq[b_tr]]), rcut[b_tr]),
                                   ry[b_tr],
                                   c26.encode_cut(np.asarray(stok[rseq[b_va]]), rcut[b_va]),
                                   ry[b_va], seed, 256)
                pb = np.full(n_row, np.nan)
                pb[seq_rows] = score_sequences(tfm, stok, rseq[seq_rows], rcut[seq_rows])
                mx, mn = f25.to_windows(pb, pr, pw, n_win)
                np.savez_compressed(stem + "_b.npz", b_tf_max=mx, b_tf_mean=mn)
                tfm.save_weights(stem + "_b_transformer.weights.h5")
                print(f"fold {fold} seed {seed:>4} view B: {len(b_tr):,} train sequences, "
                      f"Transformer {tfm.count_params():,} weights, {ep} epochs, "
                      f"{time.time()-t0:.0f}s", flush=True)


# -------------------------------------------------------------------------- merge
def merge() -> None:
    """One file per run holding every view output: the earlier ones and the new ones."""
    done = 0
    for path in sorted(glob.glob(os.path.join(c26.VIEWS_DIR, "fold*_seed*.npz"))):
        name = os.path.basename(path)
        out = dict(np.load(path))
        parts = [os.path.join(VIEWS_DIR, name[:-4] + f"_{v}.npz") for v in KEYS]
        if not all(os.path.exists(p) for p in parts):
            print(f"{name}: waiting for {[os.path.basename(p) for p in parts if not os.path.exists(p)]}")
            continue
        for v, p in zip(KEYS, parts):
            z = np.load(p)
            for k in KEYS[v]:
                out[k] = z[k]
        for part, key in ABLATIONS.items():
            p = os.path.join(VIEWS_DIR, name[:-4] + f"_{part}.npz")
            if os.path.exists(p):
                out[key] = np.load(p)["c_gnn"]
        np.savez_compressed(os.path.join(VIEWS_DIR, name), **out)
        done += 1
    print(f"merged {done} runs into {VIEWS_DIR}")


def single_views() -> pd.DataFrame:
    """Each view model on its own at the 1% budget: the threshold is the 99th percentile
    of its validation benign scores, applied to the held-out devices. One row per model,
    old and new, plus view C's GNN with kinds of edge removed. A flow view is read as the
    maximum or the mean of its flow scores per window, whichever separates validation
    attacks from validation benign windows better, as rung 4 does."""
    from sklearn.metrics import roc_auc_score
    from acre.evaluate import threshold_for_fpr
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"), columns=["y", "label", "fold", "late"])
    y, lab = W["y"].to_numpy("int64"), W["label"].to_numpy()
    models = [("A", "LightGBM (first plan)", "a_lgbm"), ("A", "boosted trees (stand-in)", "a_hgb"),
              ("A", "AAD's MLP", "a_mlp"),
              ("B", "Transformer (first plan)", "b_tf"), ("B", "1D-CNN (stand-in)", "b"),
              ("C", "GNN, all edges (first plan)", "c_gnn"),
              ("C", "GNN without 'same' edges", "c_gnn_nosame"),
              ("C", "GNN without 'prev' edges", "c_gnn_noprev"),
              ("C", "GNN without any edge", "c_gnn_noedges"),
              ("C", "boosted trees (stand-in)", "c_hgb"), ("C", "AAD's MLP", "c_mlp")]
    rows = []
    for view, title, key in models:
        runs = []
        for path in sorted(glob.glob(os.path.join(VIEWS_DIR, "fold*_seed*.npz"))):
            stem = os.path.basename(path)[:-4]
            if not stem.split("_seed")[1].isdigit():
                continue
            fold, seed = (int(s) for s in stem[4:].split("_seed"))
            z = np.load(path)
            if key not in z and key + "_max" not in z:
                continue
            va = ((W.fold != fold) & W.late).to_numpy()
            te = (W.fold == fold).to_numpy()
            if key in z:
                s = np.nan_to_num(z[key].astype("float64"), nan=-1.0)
            else:                                       # a flow view: max or mean
                cand = [np.nan_to_num(z[f"{key}_{a}"].astype("float64"), nan=-1.0) for a in ("max", "mean")]
                s = max(cand, key=lambda c: roc_auc_score(y[va], c[va]))
            thr = threshold_for_fpr(s[va & (y == 0)], f25.BUDGET)
            runs.append({"fold": fold, "seed": seed,
                         "m": r1.summarise(y[te], (s[te] >= thr).astype(int), lab[te])})
        if runs:
            p = c26.pooled(runs, "m")
            fp = [100 * np.mean([r["m"]["fpr"] for r in runs if r["fold"] == f])
                  for f in sorted({r["fold"] for r in runs})]
            rows.append({"view": view, "model": title, "runs": len(runs),
                         "balanced accuracy": p["balanced_accuracy"], "recall": p["recall"],
                         "FPR": p["fpr"], "worst fold": p["worst_fold"],
                         "FPR per fold": " / ".join(f"{x:.2f}" for x in fp)})
    return pd.DataFrame(rows)


def rung3() -> None:
    """Rung 3's learned rule on the new views, and every view model on its own."""
    res = c26.evaluate(VIEWS_DIR, f25.FIRST_PLAN)
    old = json.load(open(os.path.join(r1.REPORTS, "gotham_rung3_causal.json"), encoding="utf-8"))
    allres = {**res, **old}
    md = ["# Gotham: the first plan's view models, and rung 3 on them", "",
          "LightGBM on view A, a Transformer on view B, and a graph neural network on view C "
          "(scripts/29), trained on the rows, folds, and seeds of scripts/26, so the model is "
          "the only change. Percentages on held-out devices at the 1% budget, 4 folds, 3 seeds.", "",
          "## Each view model on its own", "",
          single_views().round(2).to_markdown(index=False), "",
          "## Rung 3 (learned rule on raw scores), one model swapped at a time", ""]
    rows = []
    for fam in f25.SWAP_CHAIN:
        runs = allres[fam]
        for key, title in (("meta", "rung 3"), ("view_A", "view A alone"), ("view_B", "view B alone"),
                           ("view_C", "view C alone")):
            p = c26.pooled(runs, key)
            rows.append({"models": f25.FAMILY_TITLES[fam], "rule": title,
                         "balanced accuracy": p["balanced_accuracy"], "recall": p["recall"],
                         "FPR": p["fpr"], "worst fold": p["worst_fold"]})
    md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
           "## Recall per attack class, rung 3 (mean of folds and seeds, and the worst fold)", ""]
    rows = []
    for fam in f25.SWAP_CHAIN:
        runs = allres[fam]
        folds = sorted({r["fold"] for r in runs})
        row = {"models": f25.FAMILY_TITLES[fam]}
        for a in r1.ATTACKS:
            v = [100 * np.nanmean([r["meta"][f"recall_{a}"] for r in runs if r["fold"] == f]) for f in folds]
            row[a], row[a + " worst"] = np.mean(v), min(v)
        rows.append(row)
    md += [pd.DataFrame(rows).round(2).to_markdown(index=False), "",
           "## Probe: recall on attack windows after a view's verdict is replaced with a benign window's", ""]
    rows = []
    for fam in f25.SWAP_CHAIN:
        rows.append({"models": f25.FAMILY_TITLES[fam],
                     **{name: 100 * np.mean([r["probe"][name]["meta"] for r in allres[fam]])
                        for name in ("none", "A", "B", "AB", "C")}})
    md += [pd.DataFrame(rows).round(2).to_markdown(index=False), ""]
    json.dump(res, open(os.path.join(r1.REPORTS, "gotham_rung3_firstplan.json"), "w", encoding="utf-8"), indent=1)
    open(os.path.join(r1.REPORTS, "gotham_rung3_firstplan.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n".join(md))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["graph", "views", "merge", "rung3"], required=True)
    ap.add_argument("--drop-relations", nargs="*", choices=list(RELATIONS), default=[],
                    help="ablation: train view C without these kinds of edge")
    ap.add_argument("--views", nargs="+", choices=list(KEYS), default=list(KEYS))
    ap.add_argument("--seeds", nargs="+", type=int, default=[42, 7, 2026])
    ap.add_argument("--folds", nargs="+", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--threads", type=int, default=6)
    args = ap.parse_args()
    {"graph": build_graph, "views": lambda: views(args), "merge": merge,
     "rung3": rung3}[args.stage]()
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
