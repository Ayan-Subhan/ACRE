"""ART attacks on the first plan's three view models, one view at a time.

Every robustness figure on Gotham so far came from a substitution probe: one view's
score of an attack window swapped for a benign window's. This script replaces the swap
with adversarial examples from ART (FGSM, BIM, PGD, DeepFool, the settings of
config/attacks_gotham.yaml, which are phase 3's) against the saved models of scripts/29:

  view A  LightGBM on raw flow statistics. No gradient, so the attack is a TRANSFER:
          an MLP surrogate is distilled from the LightGBM's own labels on the same
          training rows (--stage surrogate), attacked by ART in scale_flows' [0,1]
          space with the protocol flags frozen, mapped back to raw units, and replayed
          against the LightGBM.
  view B  the Transformer on (32, 9) packet tokens, attacked by ART directly. Presence,
          padding and the flag bits of non-TCP flows are frozen. Two readings: the
          feature-space input, and the same input projected to valid tokens.
  view C  the GNN on the window graph. ART cannot wrap a whole-graph model, so FGSM,
          BIM and PGD are run natively (src/acre/attacks/gotham.py:gnn_attack), moving
          only the attack windows' 11 host features. No DeepFool.

WHO IS ATTACKED: every attack window of the held-out fold. In views A and B the attacker
edits its own flows only (rows labelled attack, row_y == 1), not the host's benign
background, and a window's score is rebuilt from all its flows as the max and mean,
exactly as scripts/29 built it. In view C the attacker edits its own windows' features.

WHAT THE RESULTS ARE: feature-space attacks, untargeted, white-box on B and C and
transfer on A, and not adaptive to the fusion rule. Nothing checks that a real flow could
produce the edited features (START-HERE section 5.2 is the realizable version).

Flood flows repeat the same inputs millions of times. The attacks are deterministic for a
given input (no random start), so each distinct input is attacked once and the result is
broadcast back to every row that has it, which is exact.

  --stage surrogate   distil view A's surrogate per fold and seed
  --stage a|b|c       attack one view; one file per (fold, seed, attack, eps) in
                      artifacts/adversarial_gotham/, skipped if present unless --force

Before any attack, each run re-scores the clean inputs and checks they reproduce the
stored view outputs of scripts/29 on every window it will touch.

  --save-adv          also keep what each attack changed, for the realizable version
                      (scripts/34): <cell>_adv.npz next to the cell, holding the attacked
                      rows and their edited inputs (view A: raw flow statistics after
                      replay_raw; view B: the projected tokens as integers; view C: the
                      attack nodes' scaled host features). The cell itself is not rewritten:
                      the rerun's window scores must equal the stored ones (ADV_TOL).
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
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("views_firstplan", os.path.join(HERE, "29_gotham_views_firstplan.py"))
c29 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(c29)
c26, f25, r1 = c29.c26, c29.f25, c29.r1

from acre.attacks import gotham as G  # noqa: E402
from acre.attacks.generate import build_attack, one_hot, run_attack  # noqa: E402
from acre.attacks.wrappers import as_logits, wrap  # noqa: E402

CFG = yaml.safe_load(open(os.path.join(f25.ROOT, "config", "attacks_gotham.yaml"), encoding="utf-8"))
OUT_DIR = os.path.join(f25.ROOT, CFG["out_dir"])
N_A = 25                                   # 21 flow statistics + 4 protocol flags
PROTO_COLS = list(range(f25.N_LOG, N_A))   # frozen: an edit cannot change a flow's protocol
TCP_COL = f25.N_LOG + f25.PROTOS.index(6)
C_FREE = list(range(11))                   # view C: the 11 host features; the 2 absence flags frozen
TOL = {"a": 1e-9, "b": 1e-4, "c": 1e-4}    # clean re-score against the stored view outputs
ADV_TOL = 1e-4                              # --save-adv rerun against the stored attacked scores


def stem(fold, seed):
    return os.path.join(c29.VIEWS_DIR, f"fold{fold}_seed{seed}")


def cell_path(fold, seed, view, attack, eps):
    tag = "df" if attack == "deepfool" else f"eps{eps:g}"
    return os.path.join(OUT_DIR, f"fold{fold}_seed{seed}_{view}_{attack}_{tag}.npz")


def cells(view, attacks, eps_only=None):
    """(attack, eps) pairs for a view: every eps for the eps attacks, DeepFool once."""
    v = CFG["views"][view]
    out = []
    for a in v["attacks"]:
        if attacks and a not in attacks:
            continue
        out += [(a, None)] if a == "deepfool" else [(a, float(e)) for e in v["eps"]
                                                     if not eps_only or float(e) in eps_only]
    return out


def adv_path(cell: str) -> str:
    return cell[:-4] + "_adv.npz"


def todo_cells(args, fold, seed, view):
    """Cells to run: missing ones, or with --save-adv those whose edits are not saved."""
    out = []
    for c in cells(view, args.attacks, args.eps):
        path = cell_path(fold, seed, view, *c)
        if args.force or not os.path.exists(path) or (args.save_adv and not os.path.exists(adv_path(path))):
            out.append(c)
    return out


def keep_or_save(path, meta, adv, **arrays):
    """Save a new cell; or, rerunning an existing one for its edits, check the scores
    reproduce and save only the edits."""
    if os.path.exists(path) and not meta.get("_force"):
        with np.load(path) as old:
            d = max(float(np.nanmax(np.abs(old[k] - v))) if np.isfinite(v).any() else 0.0
                    for k, v in arrays.items())
            same_nan = all(np.array_equal(np.isnan(old[k]), np.isnan(v)) for k, v in arrays.items())
        if d > ADV_TOL or not same_nan:
            raise AssertionError(f"{os.path.basename(path)}: rerun differs from the stored cell "
                                 f"(max |diff| {d:.2e}, NaN pattern same: {same_nan})")
        print(f"  {os.path.basename(path)}: rerun reproduces the stored scores (max |diff| {d:.1e})", flush=True)
    else:
        meta.pop("_force", None)
        save_cell(path, meta, **arrays)
    if adv is not None:
        np.savez_compressed(adv_path(path), **adv)


def attack_params(name, eps):
    p = CFG["attacks"][name]
    return p if eps is None else G.scaled_params(p, eps)


# ------------------------------------------------------------------------- data
class Flows:
    """The causal flow rows of scripts/26 and the windows they are credited to."""

    def __init__(self):
        g = lambda n: np.load(os.path.join(c26.FV, n + ".npy"), mmap_mode="r")  # noqa: E731
        self.XA, self.stok = g("XA"), g("seq_tok")
        for k in ("row_y", "row_use", "row_ddos", "row_fold", "row_late", "pair_row",
                  "pair_win", "row_seq", "row_cut"):
            setattr(self, k[4:] if k.startswith("row_") else k, np.asarray(g(k)))
        self.W = pd.read_parquet(os.path.join(c26.OUT, "windows_rung1.parquet"))
        self.n_win, self.n_row = len(self.W), len(self.y)

    def targets(self, fold):
        """Attack windows of the fold, the attacker's own rows in them, the windows
        those rows are credited to (all of which change), and every row of those."""
        att = np.flatnonzero(((self.W.fold == fold) & (self.W.y == 1)).to_numpy())
        rows = np.unique(self.pair_row[np.isin(self.pair_win, att)])
        rows = rows[self.y[rows] == 1]
        wins = np.unique(self.pair_win[np.isin(self.pair_row, rows)])
        m = np.isin(self.pair_win, wins)
        return att, rows, wins, m

    def windows(self, score, m, wins):
        """Max and mean per window of `wins`, from per-row scores (NaN = no verdict)."""
        mx, mn = f25.to_windows(score, self.pair_row[m], self.pair_win[m], self.n_win)
        return mx[wins], mn[wins]


def check_clean(name, got, want):
    ok = np.isnan(got) == np.isnan(want)
    d = np.nanmax(np.abs(got - want)) if (~np.isnan(got)).any() else 0.0
    if not ok.all() or d > TOL[name[0]]:
        raise AssertionError(f"{name}: clean re-score differs from scripts/29's output "
                             f"(max |diff| {d:.2e}, NaN mismatches {(~ok).sum()})")
    return float(d)


def save_cell(path, meta, **arrays):
    os.makedirs(OUT_DIR, exist_ok=True)
    np.savez_compressed(path, meta=json.dumps(meta), **arrays)
    print(f"  {os.path.basename(path)}: " + ", ".join(
        f"{k} {v:.4g}" if isinstance(v, float) else f"{k} {v}"
        for k, v in meta["metrics"].items()), flush=True)


def generate(attack_name, params, clf, clf_logit, X, mask):
    """One attack over X in chunks, the attacker's rows labelled attack (class 1)."""
    attack = build_attack(attack_name, clf_logit if attack_name == "deepfool" else clf,
                          params, CFG["batch_size"])
    out = np.empty_like(X)
    for s in f25.chunks(len(X), CFG["chunk"]):
        if attack_name == "deepfool":
            xa, _ = run_attack(attack, X[s], np.ones(s.stop - s.start, int))
            out[s] = G.restore_frozen(np.clip(xa, 0.0, 1.0), X[s], mask[s])
        else:
            out[s] = attack.generate(x=np.ascontiguousarray(X[s]),
                                     y=one_hot(np.ones(s.stop - s.start, int)),
                                     mask=mask[s]).astype(np.float32)
    return out


# --------------------------------------------------------------------- view A
def surrogate(args, F: Flows) -> None:
    import lightgbm as lgb
    from acre.models.base import set_seeds
    cfg = yaml.safe_load(open(os.path.join(f25.ROOT, "config", "models.yaml"), encoding="utf-8"))
    for fold in args.folds:
        for seed in args.seeds:
            st = stem(fold, seed)
            if os.path.exists(st + "_a_surrogate.keras") and not args.force:
                print(f"fold {fold} seed {seed}: surrogate exists")
                continue
            t0 = time.time()
            # the same draws as scripts/26 and 29: identical training rows
            rng = np.random.default_rng(100 * fold + seed)
            tr = f25.capped((F.fold != fold) & ~F.late & F.use, F.ddos, f25.DDOS_CAP, rng)
            va = f25.capped((F.fold != fold) & F.late & F.use, F.ddos, f25.DDOS_CAP_VAL, rng)
            Xtr, Xva = np.asarray(F.XA[tr]), np.asarray(F.XA[va])
            booster = lgb.Booster(model_file=st + "_a_lgbm.txt")
            # distillation: the surrogate learns the LightGBM's decisions, not the labels
            ltr = (booster.predict(Xtr) >= 0.5).astype(int)
            lva = (booster.predict(Xva) >= 0.5).astype(int)
            T = Xtr.astype("float64")
            T[:, :f25.N_LOG] = np.log1p(np.abs(T[:, :f25.N_LOG]))
            lo, hi = T.min(axis=0), T.max(axis=0)
            span = np.where(hi > lo, hi - lo, 1.0)
            set_seeds(seed)
            mlp = r1.BUILDERS["mlp"](n_features=N_A, **cfg["models"]["mlp"])
            ep = f25.fit_keras(mlp, f25.scale_flows(Xtr, lo, span), ltr,
                               f25.scale_flows(Xva, lo, span), lva, seed, 256)
            mlp.save(st + "_a_surrogate.keras")
            np.savez(st + "_a_surrogate_scale.npz", lo=lo, span=span)
            # agreement with the LightGBM on the rows that will be attacked
            _, rows, _, _ = F.targets(fold)
            Xr = np.asarray(F.XA[rows])
            agree = float(((mlp.predict(f25.scale_flows(Xr, lo, span), batch_size=65536, verbose=0)[:, 1] >= 0.5)
                           == (booster.predict(Xr) >= 0.5)).mean())
            print(f"fold {fold} seed {seed:>4}: surrogate {ep} epochs, agrees with LightGBM on "
                  f"{100*agree:.2f}% of the fold's attack rows, {time.time()-t0:.0f}s", flush=True)


def view_a(args, F: Flows) -> None:
    import lightgbm as lgb
    from tensorflow import keras
    for fold in args.folds:
        att, rows, wins, m = F.targets(fold)
        rows_all = np.unique(F.pair_row[m])
        Xr = np.asarray(F.XA[rows])
        first, inv = G.unique_rows(Xr)
        Xu = Xr[first]
        for seed in args.seeds:
            st = stem(fold, seed)
            todo = todo_cells(args, fold, seed, "a")
            if not todo:
                continue
            z = np.load(st + ".npz")
            booster = lgb.Booster(model_file=st + "_a_lgbm.txt")
            clean = np.full(F.n_row, np.nan)
            for s in f25.chunks(len(rows_all), 2_000_000):
                clean[rows_all[s]] = booster.predict(np.asarray(F.XA[rows_all[s]]))
            mx, mn = F.windows(clean, m, wins)
            diff = max(check_clean("a max", mx, z["a_lgbm_max"][wins]),
                       check_clean("a mean", mn, z["a_lgbm_mean"][wins]))
            mlp = keras.models.load_model(st + "_a_surrogate.keras")
            sc = np.load(st + "_a_surrogate_scale.npz")
            lo, span = sc["lo"], sc["span"]
            Zu = f25.scale_flows(Xu, lo, span)
            clf, clf_logit = wrap(mlp, N_A), wrap(as_logits(mlp), N_A, from_logits=True)
            mask = G.flow_mask(len(Zu), N_A, PROTO_COLS)
            p_clean_u = clean[rows][first]
            s_clean_u = mlp.predict(Zu, batch_size=65536, verbose=0)[:, 1]
            print(f"fold {fold} seed {seed:>4} view A: {len(att)} attack windows, {len(rows):,} "
                  f"attack rows, {len(Xu):,} distinct, {len(wins)} windows touched; clean "
                  f"re-score max |diff| {diff:.1e}", flush=True)
            for attack, eps in todo:
                t0 = time.time()
                Za = generate(attack, attack_params(attack, eps), clf, clf_logit, Zu, mask)
                Xa = G.replay_raw(Xu, Zu, Za, lo, span, f25.N_LOG)
                p_adv_u = booster.predict(Xa)
                s_adv_u = mlp.predict(Za, batch_size=65536, verbose=0)[:, 1]
                score = clean.copy()
                score[rows] = p_adv_u[inv]
                amx, amn = F.windows(score, m, wins)
                w = np.bincount(inv, minlength=len(Xu))          # rows per distinct input
                det = lambda p: float(np.average(p >= 0.5, weights=w))  # noqa: E731
                linf = np.abs(Za - Zu).max(axis=1)
                meta = {"view": "a", "attack": attack, "eps": eps, "fold": fold, "seed": seed,
                        "params": attack_params(attack, eps), "space": "feature",
                        "strategy": "transfer", "tier": "white-box on the surrogate",
                        "crafted_on": "MLP surrogate distilled from the LightGBM",
                        "judged_on": "LightGBM (scripts/29)",
                        "metrics": {"rows": int(len(rows)), "distinct": int(len(Xu)),
                                    "lgbm_detect_clean": det(p_clean_u), "lgbm_detect_adv": det(p_adv_u),
                                    "surrogate_detect_clean": det(s_clean_u),
                                    "surrogate_detect_adv": det(s_adv_u),
                                    "linf_max": float(linf.max()), "seconds": round(time.time() - t0, 1)}}
                meta["_force"] = args.force
                adv = ({"rows": rows.astype("int64"), "inv": inv.astype("int32"), "X": Xu, "X_adv": Xa}
                       if args.save_adv else None)
                keep_or_save(cell_path(fold, seed, "a", attack, eps), meta, adv, wins=wins, max=amx, mean=amn)


# --------------------------------------------------------------------- view B
def view_b(args, F: Flows) -> None:
    import tensorflow as tf  # noqa: F401
    for fold in args.folds:
        att, rows, wins, m = F.targets(fold)
        rows_all = np.unique(F.pair_row[m])
        rows_all = rows_all[F.seq[rows_all] >= 0]
        rb = rows[F.seq[rows] >= 0]
        tcp = np.asarray(F.XA[rb, TCP_COL]) > 0.5
        # distinct inputs: first by (sequence, cut, protocol), then by token content
        k1, inv1 = G.unique_rows(np.c_[F.seq[rb], F.cut[rb], tcp].astype("int64"))
        keep = np.arange(G.SEQ_LEN)[None, :, None] < F.cut[rb][k1][:, None, None]
        tok1 = np.asarray(F.stok[F.seq[rb][k1]]) * keep
        k2, inv2 = G.unique_rows(np.concatenate(
            [tok1.reshape(len(tok1), -1), F.cut[rb][k1][:, None], tcp[k1][:, None]], axis=1).astype("uint8"))
        inv = inv2[inv1]
        X = c26.encode_cut(tok1[k2], F.cut[rb][k1][k2])
        tcp_u = tcp[k1][k2]
        mask = G.seq_mask(X, tcp_u)
        w = np.bincount(inv, minlength=len(X))
        for seed in args.seeds:
            st = stem(fold, seed)
            todo = todo_cells(args, fold, seed, "b")
            if not todo:
                continue
            z = np.load(st + ".npz")
            tfm = c29.build_transformer()
            tfm.load_weights(st + "_b_transformer.weights.h5")
            t0 = time.time()
            clean = np.full(F.n_row, np.nan)
            clean[rows_all] = c29.score_sequences(tfm, F.stok, F.seq[rows_all], F.cut[rows_all])
            mx, mn = F.windows(clean, m, wins)
            diff = max(check_clean("b max", mx, z["b_tf_max"][wins]),
                       check_clean("b mean", mn, z["b_tf_mean"][wins]))
            clf = wrap(tfm, input_shape=(G.SEQ_LEN, G.SEQ_DIM))
            clf_logit = wrap(as_logits(tfm), input_shape=(G.SEQ_LEN, G.SEQ_DIM), from_logits=True)
            p_clean_u = tfm.predict(X, batch_size=4096, verbose=0)[:, 1]
            print(f"fold {fold} seed {seed:>4} view B: {len(rb):,} attack rows with a sequence, "
                  f"{len(X):,} distinct, {len(wins)} windows touched; clean re-score max |diff| "
                  f"{diff:.1e}, {time.time()-t0:.0f}s", flush=True)
            for attack, eps in todo:
                t0 = time.time()
                Xa = generate(attack, attack_params(attack, eps), clf, clf_logit, X, mask)
                Xp = G.project_tokens(Xa, X, tcp_u)
                assert G.is_valid_tokens(Xp, tcp_u), "projection left invalid tokens"
                out, metrics = {}, {"rows": int(len(rb)), "distinct": int(len(X))}
                det = lambda p: float(np.average(p >= 0.5, weights=w))  # noqa: E731
                metrics["detect_clean"] = det(p_clean_u)
                for reading, Xr in (("feature", Xa), ("projected", Xp)):
                    p = tfm.predict(Xr, batch_size=4096, verbose=0)[:, 1]
                    score = clean.copy()
                    score[rb] = p[inv]
                    pre = "" if reading == "feature" else "proj_"
                    out[pre + "max"], out[pre + "mean"] = F.windows(score, m, wins)
                    metrics[f"detect_{reading}"] = det(p)
                metrics["linf_max"] = float(np.abs(Xa - X).max())
                metrics["tokens_changed_by_projection"] = float(
                    (np.abs(Xp - X).reshape(len(X), -1).max(axis=1) > 0).mean())
                metrics["seconds"] = round(time.time() - t0, 1)
                meta = {"view": "b", "attack": attack, "eps": eps, "fold": fold, "seed": seed,
                        "params": attack_params(attack, eps), "space": "feature and projected",
                        "strategy": "feature", "tier": "white-box",
                        "crafted_on": "Transformer (scripts/29)", "judged_on": "Transformer (scripts/29)",
                        "metrics": metrics}
                meta["_force"] = args.force
                as_int = lambda T: np.concatenate([np.rint(T[:, :, :1]), np.rint(T[:, :, 1:2] * G.N_SIZE_BINS),  # noqa: E731
                                                   np.rint(T[:, :, 2:])], axis=2).astype("uint8")
                adv = ({"rows": rb.astype("int64"), "inv": inv.astype("int32"), "tcp": tcp_u,
                        "tok": as_int(X), "tok_adv": as_int(Xp)} if args.save_adv else None)
                keep_or_save(cell_path(fold, seed, "b", attack, eps), meta, adv, wins=wins, **out)


# --------------------------------------------------------------------- view C
def view_c(args, F: Flows) -> None:
    import tensorflow as tf
    W = F.W
    feats = json.load(open(os.path.join(c26.OUT, "windows_rung1_features.json"), encoding="utf-8"))
    idx = {f: i for i, f in enumerate(feats)}
    cols = list(range(11)) + [idx["gap_absent"], idx["ipt_absent"]]   # as scripts/29 gnn_view
    log_cols = np.array([not f.startswith(r1.NO_LOG) for f in feats])[cols]
    Xw, y = W[feats].to_numpy("float32")[:, cols], W["y"].to_numpy("int64")
    edges = np.load(c29.GRAPH)
    for fold in args.folds:
        side = (W.fold == fold).to_numpy()
        tr = np.flatnonzero(((W.fold != fold) & ~W.late).to_numpy())
        X = r1.scale(Xw[tr], [Xw], log_cols)[1][0]
        adjs = [c29.adjacency(edges[r], side, F.n_win)[0] for r in c29.RELATIONS]
        att = np.flatnonzero(side & (y == 1))
        ben = np.flatnonzero(side & (y == 0))
        for seed in args.seeds:
            st = stem(fold, seed)
            todo = todo_cells(args, fold, seed, "c")
            if not todo:
                continue
            gnn = c29.build_gnn()
            gnn(tf.constant(X), adjs, training=False)
            gnn.load_weights(st + "_c_gnn.weights.h5")
            prob = lambda x: tf.nn.softmax(gnn(tf.constant(x), adjs, training=False))[:, 1].numpy().astype("float64")  # noqa: E731
            clean = prob(X)
            diff = check_clean("c", clean, np.load(st + ".npz")["c_gnn"])
            print(f"fold {fold} seed {seed:>4} view C: {len(att)} attack nodes; clean re-score "
                  f"max |diff| {diff:.1e}", flush=True)
            for attack, eps in todo:
                t0 = time.time()
                p = attack_params(attack, eps)
                Xa = G.gnn_attack(gnn, X, adjs, att, C_FREE, attack, eps=p["eps"],
                                  eps_step=p.get("eps_step"), max_iter=int(p.get("max_iter", 1)))
                adv = prob(Xa)
                moved = np.abs(adv[ben] - clean[ben]) > 1e-9
                meta = {"view": "c", "attack": attack, "eps": eps, "fold": fold, "seed": seed,
                        "params": p, "space": "feature", "strategy": "feature",
                        "tier": "white-box, whole graph (native, not ART)",
                        "crafted_on": "GNN (scripts/29)", "judged_on": "GNN (scripts/29)",
                        "metrics": {"nodes": int(len(att)),
                                    "detect_clean": float((clean[att] >= 0.5).mean()),
                                    "detect_adv": float((adv[att] >= 0.5).mean()),
                                    "benign_test_nodes_moved": float(moved.mean()),
                                    "benign_flagged_clean": float((clean[ben] >= 0.5).mean()),
                                    "benign_flagged_adv": float((adv[ben] >= 0.5).mean()),
                                    "linf_max": float(np.abs(Xa - X).max()),
                                    "seconds": round(time.time() - t0, 1)}}
                meta["_force"] = args.force
                edits = ({"nodes": att.astype("int64"), "X": X[att], "X_adv": Xa[att]}
                         if args.save_adv else None)
                keep_or_save(cell_path(fold, seed, "c", attack, eps), meta, edits, score=adv)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["surrogate", "a", "b", "c"], required=True)
    ap.add_argument("--seeds", nargs="+", type=int, default=[42, 7, 2026])
    ap.add_argument("--folds", nargs="+", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--attacks", nargs="*", default=[], help="a subset of the configured attacks")
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--eps", nargs="*", type=float, default=[], help="a subset of the configured eps")
    ap.add_argument("--save-adv", action="store_true", help="keep each attack's edited inputs (scripts/34)")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    import tensorflow as tf
    tf.config.threading.set_intra_op_parallelism_threads(args.threads)
    tf.config.threading.set_inter_op_parallelism_threads(2)
    F = Flows()
    {"surrogate": surrogate, "a": view_a, "b": view_b, "c": view_c}[args.stage](args, F)
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
