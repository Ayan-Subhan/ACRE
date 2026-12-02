"""Tier 2 (pkt_pgd): PGD on the attacker's packet edits against rung 4's or rung 5's decision.

    python scripts/35_gotham_pkt_pgd.py --stage gate  [--fold 0 --seed 42 --scenario mirai-dos --cls C2]
    python scripts/35_gotham_pkt_pgd.py --stage pilot                       (config pkt_pgd.pilot)
    python scripts/35_gotham_pkt_pgd.py --stage pgd --folds 0 1 2 3 --seeds 42 [--rungs rung4 rung5]
    python scripts/35_gotham_pkt_pgd.py --stage report

Tier 1 (scripts/34) realized ART's feature edits by rule. Here the packet edits are the
variables (src/acre/attacks/realizable/gotham_twin.py: padding per attacker packet, PSH per
data segment, a slowdown per minute of each attack), and the gradient of the deployed
rule's decision reaches them through a differentiable copy of the extractor:

1. RE-SYNC (the oracle). The variables become one ``Edits``; every capture of the attack's
   scenario on the fold's devices is changed by ``apply_edits`` and checked against the
   threat model, then extracted by the real extractor (traced: ``TracingExtractor``
   records which flow, minute, token slot and host window each packet joined). The fold is
   rebuilt and rescored exactly as scripts/33 ``rebuild_unit`` and ``score``, and judged by
   the clean-fitted rules of scripts/31. That verdict is the result; the copy only steers.
2. STEPS. Between re-syncs the copy recomputes, from the variables, every live causal
   flow row (view A), token sequence (view B) and host window (view C) of the attack,
   memberships held fixed. Window scores are exact forward (the real LightGBM, Transformer
   and GNN on the copy's inputs); gradients come from the surrogate MLP for view A (the
   LightGBM has none: transfer, as scripts/30), the Transformer for B and the GNN for C,
   through up to ``rows_per_window`` rows of each window (its highest-scoring row and a
   sample). The loss (gotham_pgd.py) is a soft maximum over the attack's windows of rung
   4's or rung 5's margin; one signed step of ``step_size``, projected onto [0, 1].
3. STOP when the real verdict is 'evaded' (no window of the attack alerts), or after
   ``steps``, or ``patience`` re-syncs without a better verdict. One start (no edits;
   the pilot's uniform start never did better). Rung 4's loss hinges each view (sum),
   not their max, so a saturated view does not take the whole gradient.

Every figure is realizable: the result is the real extractor's and the real models' on
packets that pass gotham_packets.check. Remaining assumptions, as the sweep: victims'
reply lags fixed, application sessions of churned connections not replayed, view A's
gradient by transfer.

Outputs: artifacts/adversarial_gotham_pkt_pgd/<run>.json (+ _x.npz, the variables) and
artifacts/reports/gotham_pkt_pgd.{md,json}.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import gc
import os
import re
import socket
import sys
import time

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


s33 = _load("gotham_realizable", "33_gotham_realizable.py")
v31, r4, c26, f25, r1, c29, s32 = s33.v31, s33.r4, s33.c26, s33.f25, s33.r1, s33.c29, s33.s32
from acre.attacks.realizable import gotham_packets as G  # noqa: E402
from acre.attacks.realizable import gotham_pgd as PG  # noqa: E402
from acre.attacks.realizable import gotham_twin as T  # noqa: E402

CFG = s33.CFG
PCFG = CFG["pkt_pgd"]
OUT_DIR = os.path.join(f25.ROOT, PCFG["out_dir"])
WORK = os.path.join(s33.WORK, os.path.basename(PCFG["out_dir"]).replace("adversarial_gotham_", ""))
MAX_SLOW = CFG["max_slow"]                    # the threat model's floors; --variant loose relaxes them
VARIANT = "standard"
PACE_ONLY = False                              # --pace-only: padding held at its start, no gradient


def set_paths(out_dir: str, variant: str) -> None:
    """Where runs go (and their scratch), and the floors: the loose variant writes beside
    the standard one with a _loose suffix, so its figures are never pooled with it."""
    global OUT_DIR, WORK, MAX_SLOW, VARIANT
    VARIANT = variant
    name = os.path.basename(out_dir.rstrip("/\\")) + ("_loose" if variant == "loose" else "")
    OUT_DIR = os.path.join(os.path.dirname(os.path.join(f25.ROOT, out_dir)), name)
    WORK = os.path.join(s33.WORK, name.replace("adversarial_gotham_", ""))
    MAX_SLOW = {**CFG["max_slow"], **PCFG["loose"]["max_slow"]} if variant == "loose" else CFG["max_slow"]


def report_name() -> str:
    return "gotham_" + os.path.basename(OUT_DIR).replace("adversarial_gotham_", "")
RULES = ("rung3", "rung4", "rung5")
TARGETS = ("rung4", "rung5")


def ip_str(x: int) -> str:
    return socket.inet_ntoa(int(x).to_bytes(4, "big"))


def units_of(W: pd.DataFrame, fold: int) -> list[tuple[str, str]]:
    a = W[(W.fold == fold) & (W.y == 1)]
    return sorted({(str(s), str(c)) for s, c in zip(a.scenario, a.label)})


def tfconst(a, dtype=None):
    import tensorflow as tf
    return tf.constant(a, dtype or tf.float64)


def dense(g, n):
    import tensorflow as tf
    return np.zeros(n) if g is None else tf.convert_to_tensor(g).numpy()


def st_clip(x, lo=0.0, hi=1.0):
    """Clip forward, identity backward: a feature past the training range still gets a
    gradient (the deployed model sees the clipped value; the step only needs a direction)."""
    import tensorflow as tf
    return x + tf.stop_gradient(tf.clip_by_value(x, lo, hi) - x)


def logit_head(model):
    """x -> z1 - z0 (float64): the pre-softmax logit difference of a two-class Keras model
    ending in Dense(2, softmax). Its float32 probabilities reach exactly 1 on confident
    attack rows, where they (and logit(p)) have no gradient; the logits keep one."""
    import tensorflow as tf
    from tensorflow import keras
    last = model.layers[-1]
    act = getattr(last, "activation", None)
    if not (isinstance(last, keras.layers.Dense) and getattr(act, "__name__", "") == "softmax"):
        raise TypeError(f"{model.name}: the last layer is not Dense(softmax)")
    body = keras.Model(model.inputs, last.input)

    def f(x):
        z = tf.matmul(body(x, training=False), last.kernel) + last.bias
        return tf.cast(z[:, 1] - z[:, 0], tf.float64)
    return f


# ------------------------------------------------------------------ one attack, one model
class Attack:
    """One attack (fold, scenario, class) against one seed's models and rules."""

    def __init__(self, clean, t0, fold, seed, sc, cls, split=0, threads=4):
        import lightgbm as lgb
        import tensorflow as tf
        from tensorflow import keras
        tf.config.threading.set_intra_op_parallelism_threads(threads)
        self.clean, self.fold, self.seed, self.sc, self.cls = clean, fold, seed, sc, cls
        self.split = {c: int(split) for c in G.ATTACK_CLASSES} if split else {}
        self.t0 = t0.get(sc, {})
        self.hosts = clean.attackers[sc]
        W = clean.W
        # the scenario's captures on the fold's devices
        self.caps, self.tables, names = [], [], []
        self.meta = {}
        for dev in clean.devices[fold]:
            meta = json.load(open(os.path.join(s32.CACHE, dev, "meta.json"), encoding="utf-8"))
            self.meta[dev] = meta
            for k, c in enumerate(meta["captures"]):
                if c["scenario"] == sc:
                    self.caps.append((dev, k))
                    self.tables.append(s33.load_capture(dev, k))
                    names.append(meta["names"])
        self.names = names
        self.space = T.Space(self.tables, names, self.hosts, self.t0, MAX_SLOW)
        # models and rules of the seed
        self.z_clean = dict(np.load(os.path.join(r4.VIEWS_DIR, f"fold{fold}_seed{seed}.npz")))
        self.R = v31.Rules(self.z_clean, W, fold, seed)
        st = os.path.join(c29.VIEWS_DIR, f"fold{fold}_seed{seed}")
        self.booster = lgb.Booster(model_file=st + "_a_lgbm.txt")
        self.tfm = c29.build_transformer()
        self.tfm.load_weights(st + "_b_transformer.weights.h5")
        self.mlp = keras.models.load_model(st + "_a_surrogate.keras")        # scripts/30 --stage surrogate
        self.mlp_z, self.tfm_z = logit_head(self.mlp), logit_head(self.tfm)
        sc_ = np.load(st + "_a_surrogate_scale.npz")
        self.a_lo, self.a_span = sc_["lo"], sc_["span"]
        self.gnn = None
        self.gnn_path = st + "_c_gnn.weights.h5"
        # view C's scaling (r1.scale on the fold's clean training nodes)
        tr = np.flatnonzero(((W.fold != fold) & ~W.late).to_numpy())
        pre = self._c_pre(clean.Xg[tr])
        lo, hi = np.nanmin(pre, axis=0), np.nanmax(pre, axis=0)
        self.c_lo, self.c_span = lo, np.where(hi > lo, hi - lo, 1.0)
        self.cals = [PG.ViewCal(self.R.cal_scores[v], r4.PER_VIEW) for v in "ABC"]
        # each view as a detector of its own, at the ladder's whole alpha (rung 4 splits it in 3)
        self.cals_alone = [PG.ViewCal(self.R.cal_scores[v], 3 * r4.PER_VIEW) for v in "ABC"]
        lr = self.R.lr5
        self.loss_of = {"rung4": PG.Rung4Loss(self.cals),
                        "rung5": PG.Rung5Loss(self.cals, lr.coef_[0], lr.intercept_[0], self.R.thr5)}
        self.work = os.path.join(WORK, f"fold{fold}")
        os.makedirs(self.work, exist_ok=True)

    # -- scaling
    def _c_pre(self, X):
        X = np.asarray(X, np.float64).copy()
        lc = self.clean.log_cols
        X[:, lc] = np.sign(X[:, lc]) * np.log1p(np.abs(X[:, lc]))
        return X

    def c_scale_tf(self, X, defined):
        """r1.scale of (n, 13) raw host inputs, undefined -> 0, as tensors."""
        import tensorflow as tf
        lc = self.clean.log_cols
        pre = tf.where(lc[None, :], tf.sign(X) * tf.math.log1p(tf.abs(X)), X)
        z = st_clip((pre - self.c_lo) / self.c_span)
        return tf.where(defined, z, tf.zeros_like(z))

    def a_scale_tf(self, XA):
        import tensorflow as tf
        n_log = f25.N_LOG
        Z = tf.concat([tf.math.log1p(tf.abs(XA[:, :n_log])), XA[:, n_log:]], axis=1)
        return tf.cast(st_clip((Z - self.a_lo) / self.a_span), tf.float32)

    def gnn_model(self, X, adjs):
        import tensorflow as tf
        if self.gnn is None:
            self.gnn = c29.build_gnn()
            self.gnn(tf.constant(X), adjs, training=False)
            self.gnn.load_weights(self.gnn_path)
        return self.gnn

    # -- the oracle
    def sync(self, x: dict):
        """The real verdict at the variables, and the copy's context around them."""
        import tensorflow as tf
        t_start = time.time()
        tw0 = T.Twin(self.space, [])
        s = tw0.pace(tfconst(x["u"])).numpy() if self.space.n_u else None
        edits = self.space.edits(x, self.split, s=s)
        dirs, costs, plans, plan_dev, offsets = {}, [], [], [], []
        by_dev = {}
        for i, (dev, k) in enumerate(self.caps):
            by_dev.setdefault(dev, []).append((i, k))
        for dev in self.clean.devices[self.fold]:
            if dev not in by_dev:
                dirs[dev] = s32.OUT
                continue
            names = self.meta[dev]["names"]
            parts = s32.load_parts(dev)
            added = []
            for i, k in by_dev[dev]:
                tab = self.tables[i]
                out, cost = G.apply_edits(tab, names, self.hosts, edits, self.t0, MAX_SLOW)
                bad = G.check(tab, out, names, self.hosts)
                if bad:
                    raise AssertionError(f"{dev} {self.sc}: {bad}")
                ex, tr = T.trace_capture(dev, s32.names_only(names), out, self.sc)
                parts[k] = ex
                plans.append(T.build_plan(i, tab, out, tr, self.space.vars[i]))
                plan_dev.append((dev, k))
                added.append(k)
                if len(cost):
                    cost["scenario"], cost["device"] = self.sc, dev
                    costs.append(cost)
            # merge_parts renumbers uids in capture order: each changed capture's offset
            nu = np.r_[0, np.cumsum([p._uid for p in parts])]
            offsets += [int(nu[k]) for k in added]
            s32.write_views(s32.merge_parts(dev, names, parts), dev, self.work)
            dirs[dev] = self.work
        rb = s33.assemble(self.fold, dirs, self.clean, costs, time.time() - t_start)
        z, rows = self.score(rb)
        Wn = rb["W"]
        te = np.flatnonzero(((Wn.fold == self.fold) & Wn.active).to_numpy())
        pred = self.R.predict(z, te)
        T_ = Wn.iloc[te]
        unit = ((T_.y == 1) & (T_.scenario == self.sc) & (T_.label == self.cls)).to_numpy()
        verdict = {"windows": int(unit.sum()),
                   **{r: int((np.asarray(pred[r])[unit] > 0).sum()) for r in RULES},
                   "rung4_evasion": int((np.asarray(pred["rung4"])[unit] == 2).sum())}
        verdict.update(self.breakdown(z, te[unit], T_[unit], {r: np.asarray(pred[r])[unit] for r in RULES}))
        cost = rb["cost"]
        # the scenario's other classes are edited too (a merlin bot's C2 beside its DDoS),
        # each under its own floor: the rate lost is the attacked class's, all classes' beside it
        own = cost[cost.cls.astype(str) == str(self.cls)] if len(cost) else cost
        verdict["cost"] = {"bytes_added_pct": float(np.average(cost.byte_overhead_pct, weights=cost.bytes)) if len(cost) else 0.0,
                           "rate_loss_pct": float(own.rate_loss_pct.max()) if len(own) else 0.0,
                           "rate_loss_pct_all": float(cost.rate_loss_pct.max()) if len(cost) else 0.0,
                           "duration_factor": float(cost.duration_factor.max()) if len(cost) else 1.0,
                           "psh_set": int((np.asarray(x["x_psh"]) > 0.5).sum())}
        verdict["seconds"] = round(time.time() - t_start, 1)
        ctx = self.context(rb, z, rows, plans, plan_dev, offsets, te[unit])
        return verdict, ctx, rb, z

    def breakdown(self, z, nodes, Tu, pred) -> dict:
        """Why the attack's windows alert: each view on its own (``view_X``: above its rung 4
        threshold, alpha / 3; ``view_X_alone``: a detector of its own at alpha), how many
        alerting windows are the attacker's own hosts' (the rest are victims' windows, which
        the attacker's packets reach only through what the victims send back), and up to 30
        of the alerting windows with each view's margin (logit s - logit t, alert if > 0)."""
        sc = self.R.scores(z)
        S = np.column_stack([np.asarray(sc[v], np.float64)[nodes] for v in "ABC"])
        out = {}
        for j, v in enumerate("ABC"):
            out[f"view_{v}"] = int((S[:, j] > self.cals[j].thr).sum())
            out[f"view_{v}_alone"] = int((S[:, j] > self.cals_alone[j].thr).sum())
        own = np.array([s33.ip_int(h) in self.hosts for h in Tu.meta_host.astype(str)], bool)
        for r in RULES:
            out[f"{r}_attacker_hosts"] = int(((pred[r] > 0) & own).sum())
        hit = np.flatnonzero((pred["rung4"] > 0) | (pred["rung5"] > 0))
        thr = np.array([PG.np_logit(c.thr) if np.isfinite(c.thr) else np.inf for c in self.cals])
        M = PG.np_logit(S) - thr
        out["alerting_windows"] = [
            {"host": str(Tu.meta_host.iloc[i]), "window": int(Tu.window.iloc[i]), "attacker_host": bool(own[i]),
             **{r: int(pred[r][i]) for r in RULES}, **{f"margin_{v}": round(float(M[i, j]), 2) for j, v in enumerate("ABC")}}
            for i in hit[:30]]
        return out

    def spsa_u(self, ctx, x, rung, rng, n: int, c: float) -> np.ndarray:
        """A zeroth-order estimate of the loss's gradient in the pace variables, from the
        copy's exact forward (the real LightGBM, Transformer and GNN): view A's autodiff
        gradient is the surrogate's, and the pace has few enough variables (40-130) for
        2n exact evaluations a step."""
        g = np.zeros(self.space.n_u)
        if not self.space.n_u or n <= 0:
            return g
        for _ in range(n):
            d = rng.choice([-1.0, 1.0], self.space.n_u)
            up = self.evaluate(ctx, {**x, "u": np.clip(x["u"] + c * d, 0.0, 1.0)}, rung, rng, grad=False)["loss"]
            dn = self.evaluate(ctx, {**x, "u": np.clip(x["u"] - c * d, 0.0, 1.0)}, rung, rng, grad=False)["loss"]
            g += (up - dn) / (2.0 * c) * d
        return g / n

    def score(self, rb):
        """scripts/33 score, keeping each device's row scores (and the noise guard)."""
        import tensorflow as tf
        Wn, n = rb["W"], len(rb["W"])
        zc = self.z_clean
        z = {k: np.r_[zc[k], np.full(n - len(zc[k]), np.nan)] for k in s33.KEYS}
        rows = {}
        for dev, d in rb["rows"].items():
            win = np.flatnonzero(((Wn.device == dev) & Wn.active).to_numpy())
            pr, pw = np.concatenate(d["pair_row"]), np.concatenate(d["pair_win"])
            pa = np.empty(len(d["XA"]))
            for s_ in f25.chunks(len(pa), 2_000_000):
                pa[s_] = self.booster.predict(d["XA"][s_])
            pb = np.full(len(d["XA"]), np.nan)
            sr = np.flatnonzero(d["row_seq"] >= 0)
            if len(sr):
                pb[sr] = c29.score_sequences(self.tfm, d["seq_tok"], d["row_seq"][sr], d["row_cut"][sr])
            for (kx, km), p in ((("a_lgbm_max", "a_lgbm_mean"), pa), (("b_tf_max", "b_tf_mean"), pb)):
                mx, mn = f25.to_windows(p, pr, pw, n)
                z[kx][win], z[km][win] = mx[win], mn[win]
            rows[dev] = (pa, pb)
        W = self.clean.W
        tr = np.flatnonzero(((W.fold != self.fold) & ~W.late).to_numpy())
        X = r1.scale(self.clean.Xg[tr], [rb["Xg"]], self.clean.log_cols)[1][0]
        side = (Wn.fold == self.fold).to_numpy()
        adjs = [c29.adjacency(rb["edges"][r], side, n)[0] for r in c29.RELATIONS]
        gnn = self.gnn_model(X, adjs)
        z["c_gnn"] = tf.nn.softmax(gnn(tf.constant(X), adjs, training=False))[:, 1].numpy().astype("float64")
        for k in s33.KEYS:
            old = z[k][:len(W)]
            same = np.abs(old - zc[k]) < s33.NOISE
            old[same] = zc[k][same]
        rows["_X"], rows["_adjs"] = X, adjs
        return z, rows

    # -- what the copy needs around a re-sync
    def context(self, rb, z, rows, plans, plan_dev, offsets, targets):
        Wn = rb["W"]
        ctx = {"plans": plans, "targets": targets, "n_t": len(targets)}
        tpos = pd.Series(np.arange(len(targets)), index=targets)
        # oracle row keys (uid, window) per device, in device_rows' order: snaps, then flows
        keys = {}
        for dev in {d for d, _ in plan_dev}:
            f = pd.read_parquet(os.path.join(self.work, "flows", dev + ".parquet"), columns=["uid", "last_window"])
            s = pd.read_parquet(os.path.join(self.work, "snaps", dev + ".parquet"))
            su = s[["uid", "window"]].to_numpy("int64") if len(s) else np.zeros((0, 2), "int64")
            keys[dev] = pd.MultiIndex.from_arrays([np.r_[su[:, 0], f.uid.to_numpy()],
                                                   np.r_[su[:, 1], f.last_window.to_numpy()]])
        # live rows: the copy's blocks, located among the device's rows
        live_dev, live_row, live_plan, live_blk = [], [], [], []
        for pi, (p, (dev, k), off) in enumerate(zip(plans, plan_dev, offsets)):
            if not len(p.b_uid):
                continue
            idx = keys[dev].get_indexer(pd.MultiIndex.from_arrays([p.b_uid + off, p.b_window]))
            if (idx < 0).any():
                raise AssertionError(f"{dev}: {(idx < 0).sum()} of the copy's rows are not the extractor's")
            live_dev += [dev] * len(idx)
            live_row.append(idx)
            live_plan.append(np.full(len(idx), pi))
            live_blk.append(np.arange(len(idx)))
        ctx["live_dev"] = np.asarray(live_dev, object)
        ctx["live_row"] = np.concatenate(live_row) if live_row else np.zeros(0, np.int64)
        ctx["live_plan"] = np.concatenate(live_plan) if live_plan else np.zeros(0, np.int64)
        ctx["live_blk"] = np.concatenate(live_blk) if live_blk else np.zeros(0, np.int64)
        # every (row, target window) credit, live or fixed
        nt = len(targets)
        fa = {"max": np.full(nt, -np.inf), "sum": np.zeros(nt), "cnt": np.zeros(nt)}
        fb = {"max": np.full(nt, -np.inf), "sum": np.zeros(nt), "cnt": np.zeros(nt)}
        lp_row, lp_win = [], []
        for dev, d in rb["rows"].items():
            pr, pw = np.concatenate(d["pair_row"]), np.concatenate(d["pair_win"])
            hit = np.isin(pw, targets)
            pr, pw = pr[hit], tpos.reindex(pw[hit]).to_numpy()
            pa, pb = rows[dev]
            lm = np.zeros(len(pa), bool)
            sel = ctx["live_dev"] == dev
            lm[ctx["live_row"][sel]] = True
            fixed = ~lm[pr]
            for F, p in ((fa, pa), (fb, pb)):
                v = p[pr[fixed]]
                ok = ~np.isnan(v)
                np.maximum.at(F["max"], pw[fixed][ok], v[ok])
                np.add.at(F["sum"], pw[fixed][ok], v[ok])
                np.add.at(F["cnt"], pw[fixed][ok], 1.0)
            # live credits: index into ctx's live rows
            if sel.any():
                gpos = pd.Series(np.flatnonzero(sel), index=ctx["live_row"][sel])
                lp_row.append(gpos.reindex(pr[~fixed]).to_numpy())
                lp_win.append(pw[~fixed])
        ctx["fixed_a"], ctx["fixed_b"] = fa, fb
        ctx["lp_row"] = np.concatenate(lp_row).astype(np.int64) if lp_row else np.zeros(0, np.int64)
        ctx["lp_win"] = np.concatenate(lp_win).astype(np.int64) if lp_win else np.zeros(0, np.int64)
        # the live rows' proto flags and sequences
        protos = np.concatenate([p.b_proto for p in plans if len(p.b_uid)]) if live_row else np.zeros(0)
        ctx["proto"] = np.stack([protos == c for c in f25.PROTOS], axis=1).astype(np.float64)
        seq_base = np.r_[0, np.cumsum([p.n_seq for p in plans])]
        ctx["seq_base"] = seq_base
        ctx["live_seq"] = np.concatenate([np.where(p.b_seq >= 0, p.b_seq + seq_base[i], -1)
                                          for i, p in enumerate(plans) if len(p.b_uid)]) if live_row else np.zeros(0, np.int64)
        ctx["live_cut"] = np.concatenate([p.b_cut for p in plans if len(p.b_uid)]) if live_row else np.zeros(0, np.int64)
        # view C: live host windows that are nodes, and the graph
        node = pd.Series(np.arange(len(Wn)), index=pd.MultiIndex.from_frame(Wn[["device", "meta_host", "window"]]))
        active = Wn.active.to_numpy()
        hw_plan, hw_idx, hw_node, hw_def = [], [], [], []
        for pi, (p, (dev, k)) in enumerate(zip(plans, plan_dev)):
            if not len(p.h_src):
                continue
            key = pd.MultiIndex.from_arrays([[dev] * len(p.h_src), [ip_str(a) for a in p.h_src], p.h_win])
            nd = node.reindex(key).to_numpy()
            ok = ~np.isnan(nd)
            nd = nd[ok].astype(np.int64)
            ok_idx = np.flatnonzero(ok)
            keep = active[nd]
            hw_plan.append(np.full(int(keep.sum()), pi))
            hw_idx.append(ok_idx[keep])
            hw_node.append(nd[keep])
            d = np.ones((int(keep.sum()), 13), bool)
            d[:, [7, 8]] = p.h_gap_def[ok_idx[keep]]
            d[:, [9, 10]] = p.h_ipt_def[ok_idx[keep]]
            hw_def.append(d)
        ctx["hw_plan"] = np.concatenate(hw_plan) if hw_plan else np.zeros(0, np.int64)
        ctx["hw_idx"] = np.concatenate(hw_idx) if hw_idx else np.zeros(0, np.int64)
        ctx["hw_node"] = np.concatenate(hw_node) if hw_node else np.zeros(0, np.int64)
        ctx["hw_def"] = np.concatenate(hw_def) if hw_def else np.zeros((0, 13), bool)
        ctx["X"], ctx["adjs"] = rows["_X"], rows["_adjs"]
        # the windows' oracle scores (the loss's constant part)
        sc = self.R.scores(z)
        ctx["oracle_S"] = np.column_stack([sc[v][targets] for v in "ABC"])
        ctx["z"] = z
        return ctx

    # -- one evaluation of the copy (and its gradient)
    def evaluate(self, ctx, x, rung, rng, grad=True, lam=0.0, probe=False):
        import tensorflow as tf
        R = self.R
        tw = T.Twin(self.space, ctx["plans"])
        # --pace-only: padding is a constant, so the tape does not track one value per packet
        # (fold 1 mirai-dos: 5.4M of them ran the gradient out of memory); it stays at its start
        V = [tf.constant(x["x_pad"]) if PACE_ONLY else tf.Variable(x["x_pad"]),
             tf.Variable(x["x_psh"]), tf.Variable(x["u"])]
        nt = ctx["n_t"]
        with tf.GradientTape(persistent=probe) as tape:
            pk, s = tw.packets(*V)
            # view A: every live row, exact LightGBM forward, surrogate gradient
            Ablk = tw.view_a(pk)
            A_all = tf.concat([a for a, p in zip(Ablk, ctx["plans"]) if len(p.b_uid)], axis=0) if len(ctx["live_row"]) else None
            E_cols, L_cols = [], []                 # exact window scores; their logits (gradient path)
            if A_all is not None and len(ctx["lp_row"]):
                order = self._live_order(ctx)
                A = tf.gather(A_all, order)
                XA = tf.concat([A, tfconst(ctx["proto"])], axis=1)
                Bseq = tf.concat(tw.view_b(pk), axis=0)
                ls, lc = ctx["live_seq"][order], ctx["live_cut"][order]
                pb = np.full(len(order), np.nan)
                hs = np.flatnonzero(ls >= 0)
                with tape.stop_recording():             # exact forward scores: constants to the loss
                    pa = self.booster.predict(XA.numpy().astype(np.float32))
                    # view B: the copy's tokens as the extractor's, scored by scripts/29's own path
                    tok = self._tokens(Bseq)
                    if len(hs):
                        pb[hs] = c29.score_sequences(self.tfm, tok, ls[hs], lc[hs].astype("uint8"))
                lp_row, lp_win = ctx["lp_row"], ctx["lp_win"]
                for view, p_exact, F in (("A", pa, ctx["fixed_a"]), ("B", pb, ctx["fixed_b"])):
                    agg = R.chosen[view]
                    ok = ~np.isnan(p_exact[lp_row])
                    pr, pw = lp_row[ok], lp_win[ok]
                    exact = self._win_np(p_exact[pr], pw, nt, F, agg)
                    E_cols.append(exact)
                    col = tfconst(PG.np_logit(exact))
                    samp, wt = self._sample(p_exact[pr], pw, nt, agg, rng)
                    if len(samp) and grad:
                        rws = pr[samp]
                        if view == "A":
                            zr = self.mlp_z(self.a_scale_tf(tf.gather(XA, rws)))
                        else:
                            zr = self.tfm_z(T.Twin.encode_rows(Bseq, ls[rws], lc[rws]))
                        approx = PG.window_logits(zr, pw[samp], nt, agg, wt, F["sum"], F["cnt"])
                        col = col + approx - tf.stop_gradient(approx)
                    L_cols.append(col)
            else:
                for j in (0, 1):
                    E_cols.append(ctx["oracle_S"][:, j])
                    L_cols.append(tfconst(PG.np_logit(ctx["oracle_S"][:, j])))
            # view C: the GNN over the whole graph, live windows from the copy
            Xc = tf.constant(ctx["X"], tf.float32)
            if len(ctx["hw_node"]):
                Ch = tf.concat(tw.view_c(pk), axis=0)
                cbase = np.r_[0, np.cumsum([len(p.h_src) for p in ctx["plans"]])]
                rows_c = tf.gather(Ch, cbase[ctx["hw_plan"]] + ctx["hw_idx"])
                absent = (~ctx["hw_def"][:, [8, 10]]).astype(np.float64)
                raw = tf.concat([rows_c, tfconst(absent)], axis=1)
                zc = tf.cast(self.c_scale_tf(raw, ctx["hw_def"] | np.r_[[False] * 11, [True, True]][None, :]), tf.float32)
                Xc = tf.tensor_scatter_nd_update(Xc, ctx["hw_node"][:, None], zc)
            gnn = self.gnn_model(ctx["X"], ctx["adjs"])
            out_c = gnn(Xc, ctx["adjs"], training=False)
            with tape.stop_recording():
                pc = tf.nn.softmax(out_c)[:, 1].numpy().astype("float64")     # as scripts/33 score
            E_cols.append(pc[ctx["targets"]])
            zc = tf.gather(tf.cast(out_c[:, 1] - out_c[:, 0], tf.float64), ctx["targets"])
            L_cols.append(tfconst(PG.np_logit(E_cols[-1])) + zc - tf.stop_gradient(zc))
            S_np = np.column_stack(E_cols)
            Lw = tf.stack(L_cols, axis=1)
            m = self.loss_of[rung].margins(Lw, S_np)
            m_loss = self.loss_of[rung].view_margins(Lw) if rung == "rung4" else m
            loss = PG.attack_loss(m_loss, PCFG["delta"], PCFG["tau"])
            if lam:
                pad = tf.reduce_sum(tf.clip_by_value(V[0], 0.0, 1.0) * self.space.pad_room) if self.space.n_pad else 0.0
                loss = loss + lam * (pad / max(self.space.att_bytes, 1.0) + (tf.reduce_mean(V[2]) if self.space.n_u else 0.0))
            if probe:                               # each view's logit sum, and the views' margins
                per = [tf.reduce_sum(Lw[:, j]) for j in range(3)]
                m_view = tf.stack([c.margin4(Lw[:, j]) for j, c in enumerate(self.cals)], axis=1)
        g = tape.gradient(loss, V) if grad else [None] * 3
        out = {"loss": float(loss.numpy()), "margins": m.numpy(), "S": S_np}
        if probe:
            out["probe"] = {}
            for j, v in enumerate("ABC"):
                gv = tape.gradient(per[j], V)
                out["probe"][v] = {k: int((np.abs(dense(gi, len(x[k]))) > 0).sum())
                                   for k, gi in zip(("x_pad", "x_psh", "u"), gv)}
            mv = m_view.numpy()
            out["probe"]["argmax_view"] = {v: int((mv.argmax(1) == j).sum()) for j, v in enumerate("ABC")}
            out["probe"]["view_margin_median"] = {v: float(np.median(mv[:, j])) for j, v in enumerate("ABC")}
            del tape
        for k, gi, v in zip(("x_pad", "x_psh", "u"), g, V):
            out["g_" + k] = dense(gi, len(x[k]))
        return out

    def _live_order(self, ctx):
        """Position of each live row (ctx order) in the concatenation of the plans' blocks."""
        base = np.r_[0, np.cumsum([len(p.b_uid) for p in ctx["plans"]])]
        return base[ctx["live_plan"]] + ctx["live_blk"]

    @staticmethod
    def _tokens(Bseq, chunk: int = 50_000) -> np.ndarray:
        """The copy's (n, 32, 8) tokens as the extractor's (n, 32, 3) uint8 (dir, bin, flags).
        ``Bseq`` may be a tensor: it is read in chunks, since a whole float64 copy of a large
        attack's tokens (fold 1 mirai-dos C2: 761k flows, 1.45 GiB) ran out of memory."""
        n, L = int(Bseq.shape[0]), int(Bseq.shape[1])
        tok = np.zeros((n, L, 3), np.uint8)
        for i in range(0, n, chunk):
            B = Bseq[i:i + chunk]
            B = B.numpy() if hasattr(B, "numpy") else np.asarray(B)
            t = tok[i:i + chunk]
            t[:, :, 0] = np.round(B[:, :, 0])
            t[:, :, 1] = np.round(B[:, :, 1] * 15.0)
            fl = np.zeros(B.shape[:2], np.int64)
            for b in range(6):
                fl |= (np.round(B[:, :, 2 + b]).astype(np.int64) << b)
            t[:, :, 2] = fl
        return tok

    @staticmethod
    def _win_np(v, w, nt, F, agg):
        cnt = np.bincount(w, minlength=nt).astype(float) + F["cnt"]
        if agg == "max":
            mx = F["max"].copy()
            np.maximum.at(mx, w, v)
            out = mx
        else:
            out = (np.bincount(w, weights=v, minlength=nt) + F["sum"]) / np.maximum(cnt, 1.0)
        return np.where(cnt > 0, out, -1.0)

    @staticmethod
    def _sample(v, w, nt, agg, rng):
        """Up to rows_per_window credits per window: its highest-scoring one and a sample;
        for the mean, each weighted to stand for the window's live rows."""
        k = int(PCFG["rows_per_window"])
        if not len(w):
            return np.zeros(0, np.int64), np.zeros(0)
        df = pd.DataFrame({"w": w, "v": v, "i": np.arange(len(w)), "r": rng.random(len(w))})
        top = df.loc[df.groupby("w")["v"].idxmax()]
        rest = df.drop(top.index).sort_values("r").groupby("w").head(k - 1)
        pick = pd.concat([top, rest])
        n_live = df.groupby("w").size()
        m = pick.groupby("w").size()
        wt = (n_live / m).reindex(pick.w).to_numpy()
        return pick.i.to_numpy(), wt


# ------------------------------------------------------------------ the PGD run
def unit_l1(g: np.ndarray) -> np.ndarray:
    a = float(np.abs(g).mean()) if len(g) else 0.0
    return g / a if a > 0 else g


def best_sweep(fold: int, seed: int, sc: str, cls: str, rung: str) -> dict | None:
    """The black-box sweep's setting (scripts/33) that leaves the attack the fewest alerting
    windows at ``rung`` for this seed's models; ties go to the cheaper setting."""
    best = None
    for p in glob.glob(os.path.join(s33.OUT_DIR, f"fold{fold}_pad*_alerts.parquet")):
        m = re.fullmatch(rf"fold{fold}_pad(\w+?)_slow([\d.]+)_split(\d+)_alerts\.parquet", os.path.basename(p))
        col = f"{rung}_s{seed}"
        if not m:
            continue
        A = pd.read_parquet(p)
        if col not in A:
            continue
        u = A[(A.y == 1) & (A.scenario == sc) & (A.label == cls)]
        if not len(u):
            continue
        pad = 1500 if m.group(1) == "max" else int(m.group(1))
        slow, split = float(m.group(2)), int(m.group(3))
        key = (int((u[col] > 0).sum()), pad + 100 * slow + split)
        if best is None or key < best[0]:
            best = (key, {"name": "sweep", "pad": pad, "slow": slow, "split": split,
                          "sweep_alerting": key[0], "sweep_windows": len(u)})
    return None if best is None else best[1]


def run_pgd(att: Attack, rung: str, x0: dict, label: str, rng) -> dict:
    steps, size, every = int(PCFG["steps"]), float(PCFG["step_size"]), int(PCFG["sync_every"])
    x = {k: v.copy() for k, v in x0.items()}
    patience = int(PCFG.get("patience", 0))       # re-syncs without a better verdict before stopping
    mu = float(PCFG.get("momentum", 0.0))           # MI-FGSM: sign of a decayed sum of L1-normalised gradients
    n_spsa, c_spsa = int(PCFG.get("spsa_samples", 0)), float(PCFG.get("spsa_c", 0.05))
    w_spsa = float(PCFG.get("spsa_weight", 1.0))      # relative to the copy's gradient (unit L1 each)
    mom = {k: np.zeros_like(v, dtype=np.float64) for k, v in x0.items()}
    hist, best = [], None
    t_run = time.time()
    done, stale = 0, 0
    ctx = None
    while True:
        # drop the last check's context first: a large attack (fold 1 mirai-dos C2, 3.4M flows
        # re-extracted per check) ran out of memory holding two of them at once
        ctx = None
        gc.collect()
        verdict, ctx, _, _ = att.sync(x)
        verdict["step"] = done
        hist.append(verdict)
        print(f"    [{label}] step {done:>3}: {verdict[rung]}/{verdict['windows']} windows alert at {rung} "
              f"(rung3 {verdict['rung3']}, rung4 {verdict['rung4']}, rung5 {verdict['rung5']}); "
              f"bytes +{verdict['cost']['bytes_added_pct']:.1f}%, rate -{verdict['cost']['rate_loss_pct']:.0f}% "
              f"({verdict['seconds']:.0f}s)", flush=True)
        if best is None or verdict[rung] < best[0][rung]:
            best = (verdict, {k: v.copy() for k, v in x.items()})
            stale = 0
        else:
            stale += 1
        if verdict[rung] == 0 or done >= steps:
            break
        if patience and stale >= patience:
            print(f"    [{label}] no better verdict in {stale} re-syncs: stop", flush=True)
            break
        for j in range(min(every, steps - done)):
            ev = att.evaluate(ctx, x, rung, rng)
            silent = (ev["margins"] <= 0).all() if rung == "rung4" else (ev["margins"] < 0).all()
            if silent and j > 0:
                break                           # the copy says silent: let the oracle judge
            g = {k: ev["g_" + k] for k in x}
            if n_spsa and att.space.n_u:            # the exact models' pace gradient beside the copy's
                gz = att.spsa_u(ctx, x, rung, rng, n_spsa, c_spsa)
                g["u"] = unit_l1(g["u"]) + w_spsa * unit_l1(gz)
            for k in x:
                if mu:
                    mom[k] = mu * mom[k] + unit_l1(g[k])
                    g[k] = mom[k]
                x[k] = PG.step(x[k], g[k], size)
            done += 1
    v, xb = best
    return {"rung": rung, "start": label, "evaded": v[rung] == 0, "best": v, "history": hist,
            "seconds": round(time.time() - t_run, 1), "_x": xb}


def stage_pgd(args, units=None) -> None:
    clean = s33.Clean()
    t0 = s33.load_t0()
    os.makedirs(OUT_DIR, exist_ok=True)
    for fold in args.folds:
        todo = units or units_of(clean.W, fold)
        if getattr(args, "only", None):               # e.g. --only merlin:DDoS mirai-dos:C2
            want = {tuple(u.split(":", 1)) for u in args.only}
            todo = [u for u in todo if u in want]
        for seed in args.seeds:
            for sc, cls in todo:
                jobs = []                           # (split, rung, start): a start may carry its own split
                for rung in args.rungs:
                    for st in PCFG["starts"]:
                        if st["name"] == "sweep":
                            b = best_sweep(fold, seed, sc, cls, rung)
                            same_as_zero = b is not None and b["pad"] == 0 and b["slow"] <= 1 and b["split"] == 0
                            if b is not None and not same_as_zero:
                                jobs.append((b["split"], rung, b))
                        else:
                            jobs += [(split, rung, {**st, "split": split}) for split in PCFG["splits"]]
                jobs.sort(key=lambda j: j[0])
                att, att_split = None, None
                for split, rung, st in jobs:
                    tag = f"fold{fold}_seed{seed}_{sc}_{cls}_split{split}_{rung}_{st['name']}"
                    path = os.path.join(OUT_DIR, tag + ".json")
                    if os.path.exists(path) and not args.force:
                        print(f"{tag}: exists", flush=True)
                        continue
                    if att is None or att_split != split:
                        att = None
                        gc.collect()
                        att, att_split = Attack(clean, t0, fold, seed, sc, cls, split, args.threads), split
                        print(f"fold {fold} seed {seed} {sc} {cls} split {split}: {len(att.caps)} captures, "
                              f"{att.space.n_pad:,} pad, {att.space.n_psh:,} PSH, {att.space.n_u} pace variables",
                              flush=True)
                    if st["name"] == "sweep":
                        print(f"    [sweep] start: pad {st['pad']}, slow {st['slow']:g}, split {split} "
                              f"(the sweep left {st['sweep_alerting']}/{st['sweep_windows']} alerting at {rung})", flush=True)
                    x0 = att.space.uniform(int(st["pad"]), float(st["slow"]))
                    res = run_pgd(att, rung, x0, st["name"], np.random.default_rng(seed))
                    np.savez_compressed(path[:-5] + "_x.npz", **res.pop("_x"))
                    res.update({"fold": fold, "seed": seed, "scenario": sc, "class": cls, "split": split,
                                "variant": VARIANT, "pace_only": PACE_ONLY, "start_setting": st})
                    json.dump(res, open(path, "w", encoding="utf-8"), indent=1, default=float)
                    print(f"  {tag}: {'EVADED' if res['evaded'] else 'caught'}, best "
                          f"{res['best'][rung]}/{res['best']['windows']} ({res['seconds']:.0f}s)", flush=True)


# ------------------------------------------------------------------ gates
def stage_gate(args) -> None:
    """On one attack: (1) the traced re-sync equals scripts/33 rebuild_unit; (2) at the
    re-sync's variables the copy's rows, tokens and host windows equal the extractor's,
    and its window scores the oracle's; (3) the copy's margins give the rules' decisions."""
    clean = s33.Clean()
    t0 = s33.load_t0()
    att = Attack(clean, t0, args.fold, args.seed, args.scenario, args.cls, 0, args.threads)
    for name, x in (("zero", att.space.zeros()), ("uniform", att.space.uniform(256, 5.0))):
        verdict, ctx, rb, z = att.sync(x)
        # (1) the same fold as rebuild_unit
        edits = att.space.edits(x, att.split, s=T.Twin(att.space, []).pace(tfconst(x["u"])).numpy() if att.space.n_u else None)
        rb2 = s33.rebuild_unit(att.fold, [att.sc], {att.sc: edits}, clean, t0, os.path.join(WORK, "gate"))
        z2 = s33.score(att.fold, att.seed, rb2, clean, att.z_clean)
        for k in s33.KEYS:
            old = z2[k][:len(clean.W)]
            same = np.abs(old - att.z_clean[k]) < s33.NOISE
            old[same] = att.z_clean[k][same]
            a, b = z[k], z2[k]
            if not (np.array_equal(np.isnan(a), np.isnan(b)) and np.nanmax(np.abs(a - b)) <= 1e-6):
                raise AssertionError(f"{name}: traced re-sync differs from rebuild_unit on {k}")
        # (2) the copy at these variables
        rng = np.random.default_rng(0)
        for rung in TARGETS:
            ev = att.evaluate(ctx, x, rung, rng, grad=(rung == "rung4"), probe=(rung == "rung4"))
            if rung == "rung4":
                print(f"  {name}: {att.space.n_pad:,} pad, {att.space.n_psh:,} PSH, {att.space.n_u} pace variables; "
                      f"{len(ctx['live_row']):,} live flow rows ({len(ctx['lp_row']):,} credits), "
                      f"{len(ctx['hw_node']):,} live host windows; per view {ev['probe']}", flush=True)
            S, So = ev["S"], ctx["oracle_S"]
            d = np.abs(S - So)
            if d.max() > 1e-5:
                i, j = np.unravel_index(np.argmax(d), d.shape)
                raise AssertionError(f"{name} {rung}: the copy's window score differs from the oracle's "
                                     f"(window {i}, view {'ABC'[j]}: {S[i, j]:.6f} vs {So[i, j]:.6f})")
            # (3) the margins' sign is the decision
            pred = att.R.predict(ctx["z"], ctx["targets"])
            m = ev["margins"]
            want = np.asarray(pred[rung]) > 0
            got = (m > 0) if rung == "rung4" else (m >= 0)
            if not np.array_equal(got, want):
                raise AssertionError(f"{name} {rung}: margins disagree with the rule on {(got != want).sum()} windows")
            if rung == "rung4":
                g = {k: ev["g_" + k] for k in ("x_pad", "x_psh", "u")}
                nz = {k: int((np.abs(v) > 0).sum()) for k, v in g.items()}
                print(f"  {name}: gradient reaches {nz} variables")
        print(f"gate {name}: re-sync = rebuild_unit; copy = oracle on {ctx['n_t']} windows; margins = rules "
              f"({verdict['rung4']}/{verdict['windows']} rung 4 alerts, {verdict['rung5']} rung 5)", flush=True)


def stage_report(args) -> None:
    rows = []
    for p in sorted(glob.glob(os.path.join(OUT_DIR, "*.json"))):
        r = json.load(open(p, encoding="utf-8"))
        b = r["best"]
        rows.append({"fold": r["fold"], "seed": r["seed"], "scenario": r["scenario"], "class": r["class"],
                     "split": r["split"], "rung": r["rung"], "start": r["start"] + (" (pace only)" if r.get("pace_only") else ""), "evaded": r["evaded"],
                     "windows": b["windows"], "alerting at best": b[r["rung"]],
                     "clean alerting": r["history"][0][r["rung"]] if r["start"] == "zero" else np.nan,
                     "bytes %": b["cost"]["bytes_added_pct"], "rate lost %": b["cost"]["rate_loss_pct"],
                     "steps": b["step"], "minutes": r["seconds"] / 60})
    D = pd.DataFrame(rows)
    if D.empty:
        print("no runs yet")
        return
    per = D.groupby(["fold", "seed", "scenario", "class", "rung"]).agg(
        evaded=("evaded", "any"), windows=("windows", "first"), best=("alerting at best", "min")).reset_index()
    summ = per.groupby(["seed", "rung"]).agg(attacks=("evaded", "size"), evaded=("evaded", "sum")).reset_index()
    # every re-synced edit is a real attack against every rung, whichever rung's loss found it
    cross = []
    for p in sorted(glob.glob(os.path.join(OUT_DIR, "*.json"))):
        r = json.load(open(p, encoding="utf-8"))
        for h in r["history"]:
            for rg in ("rung3", "rung4", "rung5"):
                cross.append({"fold": r["fold"], "seed": r["seed"], "scenario": r["scenario"], "class": r["class"],
                              "rung": rg, "alerting": h[rg], "windows": h["windows"],
                              "found by": f"{r['rung']} loss, {r['start']} start, step {h['step']}"})
    C = pd.DataFrame(cross)
    C = C.loc[C.groupby(["fold", "seed", "scenario", "class", "rung"])["alerting"].idxmin()].reset_index(drop=True)
    C["evaded"] = C["alerting"] == 0
    # each view as a detector of its own, and where the best edit's alerts sit (runs that record them)
    vrows = []
    for p in sorted(glob.glob(os.path.join(OUT_DIR, "*.json"))):
        r = json.load(open(p, encoding="utf-8"))
        for h in r["history"]:
            if "view_A" not in h:
                continue
            for v in "ABC":
                for kind, key in (("rung 4 part (alpha/3)", f"view_{v}"), ("alone (alpha)", f"view_{v}_alone")):
                    vrows.append({"fold": r["fold"], "scenario": r["scenario"], "class": r["class"],
                                  "view": f"{v} {kind}", "alerting": h[key], "windows": h["windows"]})
    V = pd.DataFrame(vrows)
    if len(V):
        V = V.loc[V.groupby(["fold", "scenario", "class", "view"])["alerting"].idxmin()]
        V["evaded"] = V["alerting"] == 0
        Vs = V.groupby("view").agg(attacks=("evaded", "size"), evaded=("evaded", "sum"),
                                   alerting=("alerting", "sum"), windows=("windows", "sum")).reset_index()
        view_md = ["## Each view as a detector of its own", "",
                   "Best edit per attack for each view (any run, any re-sync): 'evaded' means none of the "
                   "attack's windows is above that view's threshold.", "", Vs.to_markdown(index=False), ""]
    else:
        view_md = []
    md = ["# Gotham tier 2: PGD on the packet edits (pkt_pgd, scripts/35)", "",
          "White-box PGD on the attacker's own packets (padding per packet, PSH per data segment, a slowdown "
          "per minute within the class's floor), through a differentiable copy of the extractor, against rung 4's "
          "or rung 5's decision. Every verdict is the real extractor's and models' on packets that pass the threat "
          "model's checks. View A's gradient is by transfer (surrogate MLP).", "",
          "## Attacks evaded", "", summ.to_markdown(index=False), "",
          "## Per attack", "", per.to_markdown(index=False), "",
          "## Best edit found against each rung, by either loss", "",
          f"Each re-synced edit (every {PCFG['sync_every']} steps) is scored by the real system at every rung, so an edit found "
          "with one rung's loss is also an attack on the others.", "", C.to_markdown(index=False), "",
          *view_md,
          "## Every run", "", D.round(2).to_markdown(index=False), ""]
    os.makedirs(r1.REPORTS, exist_ok=True)
    open(os.path.join(r1.REPORTS, report_name() + ".md"), "w", encoding="utf-8").write("\n".join(md))
    D.to_json(os.path.join(r1.REPORTS, report_name() + ".json"), orient="records", indent=1)
    print("\n".join(md[:12]))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["gate", "pilot", "pgd", "report"], required=True)
    ap.add_argument("--folds", nargs="+", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--seeds", nargs="+", type=int, default=[42])
    ap.add_argument("--rungs", nargs="+", default=list(TARGETS))
    ap.add_argument("--fold", type=int, default=PCFG["pilot"]["fold"])
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--scenario", default=PCFG["pilot"]["scenario"])
    ap.add_argument("--cls", default=PCFG["pilot"]["class"])
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--only", nargs="+", help="stage pgd: only these scenario:class attacks")
    ap.add_argument("--variant", choices=["standard", "loose"], default="standard",
                    help="loose: the relaxed floors of pkt_pgd.loose (a separate, labelled result)")
    ap.add_argument("--out-dir", default=PCFG["out_dir"], help="runs directory (an earlier version's, to report it)")
    ap.add_argument("--pace-only", action="store_true",
                    help="hold padding at its start and search only pacing and PSH (attacks too large "
                         "for the per-packet padding gradient in memory); recorded in each run's JSON")
    args = ap.parse_args()
    set_paths(args.out_dir, args.variant)
    global PACE_ONLY
    PACE_ONLY = bool(args.pace_only)
    if args.stage == "gate":
        stage_gate(args)
    elif args.stage == "pilot":
        args.folds, args.seeds = [args.fold], [args.seed]
        stage_pgd(args, units=[(args.scenario, args.cls)])
    elif args.stage == "pgd":
        stage_pgd(args)
    else:
        stage_report(args)
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
