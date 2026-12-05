"""The three view models of fold 0, seed 42, run live on the demo's traffic.

For a set of windows (one or more traffic minutes) the scorer:

  A  runs the saved LightGBM model on every flow row attributed to the windows
     (scripts/26's causal rows), then takes each window's max and mean;
  B  runs the saved Transformer on those rows' packet-token sequences (deduplicated, as
     scripts/29 score_sequences does), then takes each window's max and mean;
  C  runs the saved GNN on the windows' host features and their two-hop neighbourhood in the
     graph (the GNN has two layers, so that neighbourhood decides a node's score exactly).

Inputs come from the clean extraction (data/processed/gotham) or, for a test case, from the
re-extracted traffic saved by scripts/38_gotham_demo_cases.py. Nothing here reads a saved score.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import time

import numpy as np
import pandas as pd

ACRE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPTS = os.path.join(ACRE, "scripts")
sys.path[:0] = [SCRIPTS, os.path.join(ACRE, "src")]
FOLD, SEED = 0, 42
DATA = os.path.join(ACRE, "data", "processed", "gotham")
FV = os.path.join(DATA, "flowviews_causal")
MODELS = os.path.join(ACRE, "artifacts", "models", "gotham_views_firstplan", f"fold{FOLD}_seed{SEED}")
RELATIONS = ("talk", "same", "prev")


def _load(name, file):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, file))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def csr(keys: np.ndarray, vals: np.ndarray, n: int):
    """Index ``vals`` by ``keys`` in [0, n): returns (ptr, vals sorted by key)."""
    order = np.argsort(keys, kind="stable")
    ptr = np.zeros(n + 1, np.int64)
    np.add.at(ptr, keys + 1, 1)
    return np.cumsum(ptr), vals[order]


def gather(ptr, vals, ids):
    """Concatenated vals of every id, and which position in ``ids`` each came from."""
    lo, hi = ptr[ids], ptr[ids + 1]
    n = hi - lo
    if n.sum() == 0:
        return np.zeros(0, vals.dtype), np.zeros(0, np.int64)
    idx = np.repeat(lo - np.cumsum(np.r_[0, n[:-1]]), n) + np.arange(n.sum())
    return vals[idx], np.repeat(np.arange(len(ids)), n)


class FlowStore:
    """Flow rows, their windows and their sequences: the clean extraction or a case's overlay."""

    def __init__(self, XA, row_seq, row_cut, seq_tok, pair_row, pair_node, n_nodes):
        self.XA, self.row_seq, self.row_cut, self.seq_tok = XA, row_seq, row_cut, seq_tok
        self.ptr, self.rows = csr(np.asarray(pair_node, np.int64), np.asarray(pair_row, np.int64), n_nodes)


class GraphStore:
    """Raw host features of nodes, and the in-edges (receiver <- sender) of each relation,
    already restricted to one side of the split, with each receiver's full in-degree."""

    def __init__(self, X_raw: dict, edges: dict, n_nodes: int):
        self.X_raw = X_raw                     # node id -> row of features, via .get
        self.inc = {}
        for r in RELATIONS:
            e = np.asarray(edges[r], np.int64).reshape(-1, 2)
            self.inc[r] = csr(e[:, 0], e[:, 1], n_nodes)


class Scorer:
    def __init__(self, threads: int = 4):
        t0 = time.time()
        import lightgbm as lgb
        import tensorflow as tf
        try:
            tf.config.threading.set_intra_op_parallelism_threads(threads)
        except RuntimeError:            # TensorFlow already running in this process
            pass
        self.tf = tf
        self.c29 = _load("gotham_views_firstplan", "29_gotham_views_firstplan.py")
        self.c26, self.f25, self.r1 = self.c29.c26, self.c29.f25, self.c29.r1
        c29 = self.c29
        W = pd.read_parquet(os.path.join(DATA, "windows_rung1.parquet"))
        self.W = W
        self.n = len(W)
        # view A and B inputs: the clean causal flow rows (memory-mapped)
        g = lambda name: np.load(os.path.join(FV, name + ".npy"), mmap_mode="r")  # noqa: E731
        pw = np.asarray(g("pair_win"))
        pr = np.asarray(g("pair_row"))
        keep = np.isin(pw, np.flatnonzero((W.fold == FOLD).to_numpy()))      # the held-out devices
        self.clean_flows = FlowStore(g("XA"), g("row_seq"), g("row_cut"), g("seq_tok"), pr[keep], pw[keep], self.n)
        # view C inputs: 13 host features per node, scaled with the fold's training nodes
        feats = json.load(open(os.path.join(DATA, "windows_rung1_features.json"), encoding="utf-8"))
        idx = {f: i for i, f in enumerate(feats)}
        cols = list(range(11)) + [idx["gap_absent"], idx["ipt_absent"]]
        self.log_cols = np.array([not f.startswith(self.r1.NO_LOG) for f in feats])[cols]
        Xw = W[feats].to_numpy("float32")[:, cols]
        tr = np.flatnonzero(((W.fold != FOLD) & ~W.late).to_numpy())
        self.Xtr = Xw[tr]
        self._scale_fit()
        edges = dict(np.load(c29.GRAPH))
        side = (W.fold == FOLD).to_numpy()
        same_side = {r: edges[r][side[edges[r][:, 0]] == side[edges[r][:, 1]]] for r in RELATIONS}
        self.clean_graph = GraphStore(Xw, same_side, self.n)
        # the three models
        self.booster = lgb.Booster(model_file=MODELS + "_a_lgbm.txt")
        self.tfm = c29.build_transformer()
        self.tfm.load_weights(MODELS + "_b_transformer.weights.h5")
        self.gnn = c29.build_gnn()
        x0 = tf.zeros((2, Xw.shape[1]), tf.float32)
        a0 = [tf.sparse.SparseTensor(np.zeros((0, 2), np.int64), np.zeros(0, np.float32), (2, 2)) for _ in RELATIONS]
        self.gnn(x0, a0, training=False)
        self.gnn.load_weights(MODELS + "_c_gnn.weights.h5")
        self.load_seconds = time.time() - t0

    # -- scaling (scripts/22 scale, fitted on the fold's training nodes)
    def _scale_fit(self):
        X = self._pre(self.Xtr)
        self.lo, hi = np.nanmin(X, axis=0), np.nanmax(X, axis=0)
        self.span = np.where(hi > self.lo, hi - self.lo, 1.0)

    def _pre(self, X):
        X = np.asarray(X, "float64").copy()
        X[:, self.log_cols] = np.sign(X[:, self.log_cols]) * np.log1p(np.abs(X[:, self.log_cols]))
        return X

    def scale(self, X):
        Z = np.clip((self._pre(X) - self.lo) / self.span, 0.0, 1.0)
        return np.nan_to_num(Z, nan=0.0).astype("float32")

    # -- one batch of windows
    def score(self, nodes: np.ndarray, flows: list[tuple[FlowStore, np.ndarray]], graph: GraphStore) -> tuple[dict, dict]:
        """Scores of ``nodes`` (node ids in ``graph``). ``flows`` lists (store, mask over nodes):
        the store that holds each node's flow rows."""
        t0 = time.time()
        k = len(nodes)
        out = {key: np.full(k, np.nan) for key in ("a_lgbm_max", "a_lgbm_mean", "b_tf_max", "b_tf_mean")}
        n_rows = n_seq = n_uniq = 0
        for store, mask in flows:
            pos = np.flatnonzero(mask)
            if not len(pos):
                continue
            rows, which = gather(store.ptr, store.rows, nodes[pos])
            if not len(rows):
                continue
            urows, inv = np.unique(rows, return_inverse=True)
            n_rows += len(urows)
            XA = np.asarray(store.XA[np.sort(urows)])           # mmap: read only these rows
            pa = self.booster.predict(XA)
            rseq = np.asarray(store.row_seq[urows])
            rcut = np.asarray(store.row_cut[urows])
            pb = np.full(len(urows), np.nan)
            sr = np.flatnonzero(rseq >= 0)
            if len(sr):
                n_seq += len(sr)
                pb[sr], u = self._sequences(store.seq_tok, rseq[sr], rcut[sr])
                n_uniq += u
            win = pos[which]
            for (kx, km), p in ((("a_lgbm_max", "a_lgbm_mean"), pa), (("b_tf_max", "b_tf_mean"), pb)):
                mx, mn = self.f25.to_windows(p, inv, win, k)
                have = ~np.isnan(mx)
                out[kx][have], out[km][have] = mx[have], mn[have]
        t_ab = time.time() - t0
        out["c_gnn"], n_nodes = self._gnn(nodes, graph)
        stats = {"flows": int(n_rows), "sequences": int(n_seq), "distinct_sequences": int(n_uniq),
                 "graph_nodes": int(n_nodes), "seconds_ab": round(t_ab, 3),
                 "seconds": round(time.time() - t0, 3)}
        return out, stats

    def _sequences(self, stok, seq, cut):
        """scripts/29 score_sequences, with a direct model call: each distinct input once."""
        tf = self.tf
        L = self.c29.SEQ_LEN
        keep = np.arange(L)[None, :, None] < cut[:, None, None]
        tok = np.asarray(stok[seq]) * keep
        key = np.ascontiguousarray(np.concatenate([tok.reshape(len(tok), -1), cut[:, None]], axis=1).astype("uint8"))
        _, first, inv = np.unique(key.view([("", key.dtype)] * key.shape[1]), return_index=True, return_inverse=True)
        X = self.c26.encode_cut(tok[first], cut[first])
        # the Transformer ends in a softmax: column 1 is the attack probability
        p = np.concatenate([self.tfm(tf.constant(X[s]), training=False).numpy()[:, 1]
                            for s in self.f25.chunks(len(X), 4096)])
        return p[inv.ravel()].astype("float64"), len(first)

    def _gnn(self, nodes, graph: GraphStore):
        """The GNN's score of ``nodes`` from their two-hop neighbourhood."""
        tf = self.tf
        S0 = np.unique(nodes)
        hop1 = [gather(*graph.inc[r], S0)[0] for r in RELATIONS]
        S1 = np.setdiff1d(np.unique(np.concatenate(hop1)), S0) if any(len(h) for h in hop1) else np.zeros(0, np.int64)
        S01 = np.r_[S0, S1]
        hop2 = [gather(*graph.inc[r], S1)[0] for r in RELATIONS] if len(S1) else []
        S2 = np.setdiff1d(np.unique(np.concatenate(hop2)), S01) if any(len(h) for h in hop2) else np.zeros(0, np.int64)
        S = np.r_[S01, S2]
        X = self.scale(graph.X_raw[S])
        # each relation's mean over senders (scripts/29 adjacency): rows for S0 and S1 carry
        # every in-edge they have in the full graph, so their means are exact
        loc = np.full(int(S.max()) + 1, -1, np.int64)
        loc[S] = np.arange(len(S))
        adjs = []
        for r in RELATIONS:
            ptr, snd = graph.inc[r]
            deg = (ptr[S01 + 1] - ptr[S01]).astype("float32")
            ss, rr = gather(ptr, snd, S01)
            e = np.column_stack([rr, loc[ss]]) if len(rr) else np.zeros((0, 2), np.int64)
            w = (1.0 / deg[rr]).astype("float32") if len(rr) else np.zeros(0, np.float32)
            order = np.lexsort((e[:, 1], e[:, 0])) if len(e) else np.zeros(0, np.int64)
            adjs.append(tf.sparse.SparseTensor(e[order], w[order], (len(S), len(S))))
        p = tf.nn.softmax(self.gnn(tf.constant(X), adjs, training=False))[:, 1].numpy().astype("float64")
        pos = {int(v): i for i, v in enumerate(S0)}
        return np.array([p[pos[int(v)]] for v in nodes]), len(S)
