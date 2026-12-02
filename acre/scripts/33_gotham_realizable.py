"""Realizable attacks on the Gotham ladder: change the attacker's packets, re-extract,
rescore every view, and apply rungs 3, 4 and 5 (START-HERE section 5.2).

    python scripts/33_gotham_realizable.py --stage t0
    python scripts/33_gotham_realizable.py --stage sweep --folds 0 [--configs 0 6]
    python scripts/33_gotham_realizable.py --stage report

What an attack is: src/acre/attacks/realizable/gotham_packets.py (pad, slow, split on the
attacker's own attack-labelled packets, the victim's replies following). Settings and the
sweep grid: config/realism_gotham.yaml. Packet tables: scripts/32_gotham_packets.py.

For one setting theta and one fold:
1. Every capture of the fold's two attack devices is changed by theta (per class, within
   its floor) and checked against the threat model's invariants.
2. The extractor runs on the changed tables (``consume_packets``), so every feature is
   the one a capture of that traffic would give.
3. The device's windows are rebuilt from the new host table. A window whose key
   (device, host, minute) existed keeps its row; one that no longer exists is dropped;
   a new one (slowed traffic reaches later minutes) is added. The causal flow rows and
   their tokens are rebuilt by scripts/26's ``device_rows``, and view C's graph by
   scripts/29's three edge rules on the new node set.
4. The saved first-plan models score the rebuilt views (nothing is retrained), and the
   rules of rungs 3, 4 and 5, fitted on the clean outputs as in scripts/31, decide every
   test window.

theta = 0 must reproduce the stored rung 3, 4 and 5 confusion counts for every run, and
the sweep stops if it does not. Every figure is realizable: the edits are packets.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import socket
import sys
import time

import numpy as np
import pandas as pd
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


v31 = _load("art_rung45", "31_gotham_art_rung45.py")
r5, r4, c26, f25, r1 = v31.r5, v31.r4, v31.c26, v31.f25, v31.r1
c29 = v31.v30.c29
s32 = _load("gotham_packets_cache", "32_gotham_packets.py")
from acre.attacks.realizable import gotham_packets as G  # noqa: E402

CFG = yaml.safe_load(open(os.path.join(HERE, "..", "config", "realism_gotham.yaml"), encoding="utf-8"))
OUT_DIR = os.path.join(f25.ROOT, CFG["out_dir"])
WORK = CFG["work_dir"]
T0_PATH = os.path.join(s32.CACHE, "t0.json")
RULES = v31.RULES
KEYS = ("a_lgbm_max", "a_lgbm_mean", "b_tf_max", "b_tf_mean", "c_gnn")
GNN_FEATS = s32.C_FEATS + ["gap_absent", "ipt_absent"]
NOISE = 1e-6                    # score change below float32 noise: treated as unchanged


def ip_int(s: str) -> int:
    return int.from_bytes(socket.inet_aton(s), "big")


def theta_of(d: dict) -> G.Theta:
    return G.Theta(pad=G.PAD_MAX if str(d["pad"]) == "max" else int(d["pad"]),
                   slow=float(d["slow"]), split=int(d["split"]))


# ------------------------------------------------------------------ the clean state
class Clean:
    def __init__(self):
        self.W = pd.read_parquet(os.path.join(c26.OUT, "windows_rung1.parquet"))
        feats = json.load(open(os.path.join(c26.OUT, "windows_rung1_features.json"), encoding="utf-8"))
        idx = {f: i for i, f in enumerate(feats)}
        self.cols = list(range(11)) + [idx["gap_absent"], idx["ipt_absent"]]     # as scripts/29
        assert [feats[i] for i in self.cols] == GNN_FEATS
        self.log_cols = np.array([not f.startswith(r1.NO_LOG) for f in feats])[self.cols]
        self.Xg = self.W[GNN_FEATS].to_numpy("float32")
        self.edges = dict(np.load(c29.GRAPH))
        att = self.W[self.W.y == 1]
        self.attackers = {sc: {ip_int(h) for h in g.meta_host.unique()} for sc, g in att.groupby("scenario")}
        self.devices = {f: sorted(set(self.W.loc[self.W.fold == f, "device"]) & set(s32.ATTACK_DEVICES))
                        for f in range(4)}


# ------------------------------------------------------------------ stage t0
def stage_t0(clean: Clean) -> None:
    """Each attack's first send time over every capture that saw it: slowing stretches
    the attack about this instant, identically in every capture."""
    t0: dict[str, int] = {}
    for dev in s32.ATTACK_DEVICES:
        meta, tables = s32.load_device(dev)
        for c, tab in zip(meta["captures"], tables):
            hosts = clean.attackers.get(c["scenario"], set())
            m, cls = G.attacker_rows(tab, meta["names"], hosts)
            if not m.any():
                continue
            df = pd.DataFrame({"h": tab["src"][m], "c": cls[m], "us": tab["us"][m]})
            for (h, k), v in df.groupby(["h", "c"])["us"].min().items():
                key = f"{c['scenario']}|{h}|{k}"
                t0[key] = int(min(t0.get(key, v), v))
    json.dump(t0, open(T0_PATH, "w"), indent=0)
    print(f"{len(t0)} attacks (scenario, host, class) with a first send time -> {T0_PATH}")


def load_t0() -> dict:
    out = {}
    for k, v in json.load(open(T0_PATH)).items():
        sc, h, c = k.split("|")
        out.setdefault(sc, {})[(int(h), c)] = int(v)
    return out


# ------------------------------------------------------------------ one theta, one fold
def transform_device(dev, theta, clean: Clean, t0) -> tuple[dict, list, list, pd.DataFrame]:
    meta, tables = s32.load_device(dev)
    outs, costs = [], []
    for c, tab in zip(meta["captures"], tables):
        sc = c["scenario"]
        hosts = clean.attackers.get(sc, set())
        if theta.is_zero() or not hosts:
            outs.append(tab)
            continue
        per = {k: G.clamp(theta, k, CFG["max_slow"]) for k in G.ATTACK_CLASSES}
        out, cost = G.apply(tab, meta["names"], hosts, per, t0.get(sc, {}))
        bad = G.check(tab, out, meta["names"], hosts)
        if bad:
            raise AssertionError(f"{dev} {sc} {theta.tag()}: {bad}")
        outs.append(out)
        if len(cost):
            cost["scenario"], cost["device"] = sc, dev
            costs.append(cost)
    return meta, [c["scenario"] for c in meta["captures"]], outs, \
        (pd.concat(costs, ignore_index=True) if costs else pd.DataFrame())


def talk_edges(f, s, wd):
    """scripts/29 build_graph's 'talk' rule for one device, on the given node numbers."""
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
    return e[["u", "v"]].to_numpy("int64")


def same_prev_edges(Wa):
    """scripts/29 build_graph's 'same' and 'prev' rules over the active nodes."""
    same = []
    for _, g in Wa.groupby(["scenario", "window", "meta_host"])["node"]:
        if len(g) > 1:
            n = g.to_numpy()
            a, b = np.meshgrid(n, n, indexing="ij")
            same.append(np.column_stack([a.ravel(), b.ravel()])[a.ravel() != b.ravel()])
    same = np.concatenate(same) if same else np.zeros((0, 2), "int64")
    P = Wa.assign(window=Wa["window"] + 1).rename(columns={"node": "sender"})
    prev = Wa.merge(P[["device", "meta_host", "window", "sender"]],
                    on=["device", "meta_host", "window"])[["node", "sender"]].to_numpy("int64")
    return same, prev


def rebuild(fold, theta, clean: Clean, t0, work) -> dict:
    """Changed captures -> views -> the fold's new window set, flow rows and graph."""
    W = clean.W
    devs = clean.devices[fold]
    costs, t_ext = [], time.time()
    for dev in devs:
        done = os.path.join(work, f"done_{dev}")        # written last: a killed run redoes it
        if not os.path.exists(done):
            meta, scen, outs, cost = transform_device(dev, theta, clean, t0)
            s32.extract_tables(dev, meta["names"], scen, outs, work)
            if len(cost):
                cost.to_parquet(os.path.join(work, f"cost_{dev}.parquet"), index=False)
            open(done, "w").close()
        p = os.path.join(work, f"cost_{dev}.parquet")
        if os.path.exists(p):
            costs.append(pd.read_parquet(p))
    t_ext = time.time() - t_ext
    return assemble(fold, {dev: work for dev in devs}, clean, costs, t_ext)


def load_capture(dev: str, k: int) -> dict:
    meta = json.load(open(os.path.join(s32.CACHE, dev, "meta.json"), encoding="utf-8"))
    with np.load(os.path.join(s32.CACHE, dev, meta["captures"][k]["file"])) as z:
        return {key: z[key] for key in z.files}


def rebuild_unit(fold, scenarios, edits, clean: Clean, t0, work) -> dict:
    """``rebuild`` for per-minute edits, re-extracting only the captures of ``scenarios``:
    every other capture keeps its clean extractor (scripts/32 --stage parts), merged back
    in capture order. Devices with nothing to change read the stored views. ``edits`` is
    one ``G.Edits`` for every scenario, or a dict scenario -> Edits (an attacker address
    can attack in several scenarios, each with its own schedule)."""
    t_ext = time.time()
    dirs, costs = {}, []
    for dev in clean.devices[fold]:
        meta = json.load(open(os.path.join(s32.CACHE, dev, "meta.json"), encoding="utf-8"))
        ks = [k for k, c in enumerate(meta["captures"])
              if c["scenario"] in scenarios and clean.attackers.get(c["scenario"])]
        if not ks:
            dirs[dev] = s32.OUT
            continue
        parts = s32.load_parts(dev)
        for k in ks:
            sc = meta["captures"][k]["scenario"]
            hosts = clean.attackers[sc]
            tab = load_capture(dev, k)
            e = edits.get(sc, G.Edits()) if isinstance(edits, dict) else edits
            out, cost = G.apply_edits(tab, meta["names"], hosts, e, t0.get(sc, {}), CFG["max_slow"])
            bad = G.check(tab, out, meta["names"], hosts)
            if bad:
                raise AssertionError(f"{dev} {sc}: {bad}")
            parts[k] = s32.extract_parts(dev, meta["names"], [sc], [out])[0]
            if len(cost):
                cost["scenario"], cost["device"] = sc, dev
                costs.append(cost)
        s32.write_views(s32.merge_parts(dev, meta["names"], parts), dev, work)
        dirs[dev] = work
    return assemble(fold, dirs, clean, costs, time.time() - t_ext)


def assemble(fold, dirs: dict, clean: Clean, costs: list, t_ext: float) -> dict:
    """The fold's new window set, causal flow rows, tokens and graph, from each test
    device's views in ``dirs[device]``."""
    W = clean.W
    devs = clean.devices[fold]
    # the window set: keep rows whose key survives, drop the rest, add new keys
    n = len(W)
    keep_cols = ["device", "scenario", "meta_host", "window", "label", "y", "fold"]
    Wn = W[keep_cols].copy()
    Wn["active"] = True
    Xg = clean.Xg.copy()
    add_rows, add_X = [], []
    for dev in devs:
        new = s32.host_windows(pd.read_parquet(os.path.join(dirs[dev], "hosts", dev + ".parquet")))
        old = Wn.index[Wn.device == dev]
        okey = pd.MultiIndex.from_frame(Wn.loc[old, ["meta_host", "window"]])
        nkey = pd.MultiIndex.from_frame(new[["meta_host", "window"]])
        pos = okey.get_indexer(nkey)
        hit = pos >= 0
        rows = old[pos[hit]]
        Wn.loc[rows, ["scenario", "label", "y"]] = new.loc[hit, ["scenario", "label", "y"]].to_numpy()
        Xg[rows] = new.loc[hit, GNN_FEATS].to_numpy("float32")
        gone = np.setdiff1d(old, rows)
        Wn.loc[gone, "active"] = False
        extra = new[~hit]
        if len(extra):
            add_rows.append(extra[["device", "scenario", "meta_host", "window", "label", "y"]].assign(fold=fold, active=True))
            add_X.append(extra[GNN_FEATS].to_numpy("float32"))
    if add_rows:
        Wn = pd.concat([Wn] + add_rows, ignore_index=True)
        Xg = np.vstack([Xg] + add_X)
    Wn["y"] = Wn["y"].astype("int8")
    Wn["node"] = np.arange(len(Wn), dtype="int64")

    # causal flow rows and tokens of the changed devices, on the new window numbers
    rows = {}
    for dev in devs:
        f, s, seqz = c26.read_device(dev, dirs[dev])
        wd = Wn[(Wn.device == dev) & Wn.active][["meta_host", "window", "node"]].rename(columns={"node": "row"})
        rows[dev] = c26.device_rows(dev, f, s, seqz, wd, fold, {})
        rows[dev]["talk"] = talk_edges(f, s, wd.rename(columns={"row": "node"}))

    # the graph: stored 'talk' off the changed devices, new 'talk' on them, 'same' and
    # 'prev' recomputed over the active nodes
    changed = np.zeros(len(Wn), bool)
    changed[np.flatnonzero(W.device.isin(devs).to_numpy())] = True
    t = clean.edges["talk"]
    t = t[~(changed[t[:, 0]] | changed[t[:, 1]])]
    newt = np.concatenate([rows[d]["talk"] for d in devs]) if devs else np.zeros((0, 2), "int64")
    newt = np.unique(np.concatenate([newt, newt[:, ::-1]]), axis=0) if len(newt) else newt
    talk = np.unique(np.concatenate([t, newt]), axis=0)
    same, prev = same_prev_edges(Wn[Wn.active])
    return {"W": Wn, "Xg": Xg, "rows": rows, "edges": {"talk": talk, "same": same, "prev": prev},
            "cost": pd.concat(costs, ignore_index=True) if costs else pd.DataFrame(),
            "seconds_extract": t_ext}


def score(fold, seed, rb, clean: Clean, z_clean) -> dict:
    """The saved first-plan models on the rebuilt fold: window scores for every node."""
    import lightgbm as lgb
    import tensorflow as tf
    Wn, n = rb["W"], len(rb["W"])
    z = {k: np.r_[z_clean[k], np.full(n - len(z_clean[k]), np.nan)] for k in KEYS}
    st = os.path.join(c29.VIEWS_DIR, f"fold{fold}_seed{seed}")
    booster = lgb.Booster(model_file=st + "_a_lgbm.txt")
    tfm = c29.build_transformer()
    tfm.load_weights(st + "_b_transformer.weights.h5")
    for dev, d in rb["rows"].items():
        win = np.flatnonzero(((Wn.device == dev) & Wn.active).to_numpy())
        pr, pw = np.concatenate(d["pair_row"]), np.concatenate(d["pair_win"])
        pa = np.empty(len(d["XA"]))
        for s in f25.chunks(len(pa), 2_000_000):
            pa[s] = booster.predict(d["XA"][s])
        pb = np.full(len(d["XA"]), np.nan)
        sr = np.flatnonzero(d["row_seq"] >= 0)
        if len(sr):
            pb[sr] = c29.score_sequences(tfm, d["seq_tok"], d["row_seq"][sr], d["row_cut"][sr])
        for (kx, km), p in ((("a_lgbm_max", "a_lgbm_mean"), pa), (("b_tf_max", "b_tf_mean"), pb)):
            mx, mn = f25.to_windows(p, pr, pw, n)
            z[kx][win], z[km][win] = mx[win], mn[win]
    # view C: the GNN over the whole rebuilt graph, scaled as in training
    W = clean.W
    tr = np.flatnonzero(((W.fold != fold) & ~W.late).to_numpy())
    X = r1.scale(clean.Xg[tr], [rb["Xg"]], clean.log_cols)[1][0]
    side = (Wn.fold == fold).to_numpy()
    adjs = [c29.adjacency(rb["edges"][r], side, n)[0] for r in c29.RELATIONS]
    gnn = c29.build_gnn()
    gnn(tf.constant(X), adjs, training=False)
    gnn.load_weights(st + "_c_gnn.weights.h5")
    z["c_gnn"] = tf.nn.softmax(gnn(tf.constant(X), adjs, training=False))[:, 1].numpy().astype("float64")
    return z


def verdict_record(Wn, te, pred) -> dict:
    """Window and episode outcomes per rule on the test windows."""
    T = Wn.iloc[te].reset_index(drop=True)
    att = (T.y == 1).to_numpy()
    rec = {"n_attack": int(att.sum()), "n_benign": int((~att).sum()),
           "n_class": {a: int((att & (T.label == a)).to_numpy().sum()) for a in r1.ATTACKS}}
    ep = T[att].groupby(["device", "scenario", "meta_host", "label"]).ngroup().to_numpy()
    first_win = T[att].groupby(["device", "scenario", "meta_host", "label"])["window"].transform("min").to_numpy()
    ep_cls = T[att].groupby(["device", "scenario", "meta_host", "label"])["label"].first().to_numpy()
    rec["n_episodes"] = {a: int((ep_cls == a).sum()) for a in r1.ATTACKS}
    for rule in RULES:
        o = pred[rule]
        hit = o[att] > 0
        r = {"tp": int(hit.sum()), "fp": int((o[~att] > 0).sum()),
             **{f"tp_{a}": int((hit & (T.label[att] == a).to_numpy()).sum()) for a in r1.ATTACKS}}
        if rule == "rung4":
            r["evasion"] = int((o[att] == 2).sum())
        det = pd.Series(hit).groupby(ep).any().to_numpy()
        delay = pd.Series(np.where(hit, T.window[att].to_numpy() - first_win, np.nan)).groupby(ep).min().to_numpy()
        r["episodes_detected"] = {a: int(det[ep_cls == a].sum()) for a in r1.ATTACKS}
        r["minutes_to_alert"] = {a: (float(np.nanmedian(delay[(ep_cls == a) & det])) if (det & (ep_cls == a)).any() else None)
                                 for a in r1.ATTACKS}
        rec[rule] = r
    return rec


def stored_counts():
    stored = {name: {(r["fold"], r["seed"]): r for r in json.load(
        open(os.path.join(r1.REPORTS, f), encoding="utf-8"))[v31.FAM]}
        for name, f in (("rung3", "gotham_rung3_firstplan.json"), ("rung4", "gotham_rung4.json"),
                        ("rung5", "gotham_rung5.json"))}
    pick = {"rung3": lambda r: r["meta"], "rung4": lambda r: r["pooled"]["metrics"],
            "rung5": lambda r: r["p_faked"]["metrics"]}
    return stored, pick


def stage_sweep(args, clean: Clean) -> None:
    import tensorflow as tf
    tf.config.threading.set_intra_op_parallelism_threads(args.threads)
    t0 = load_t0()
    grid = CFG["sweep"]
    configs = args.configs if args.configs else list(range(len(grid)))
    stored, pick = stored_counts()
    os.makedirs(OUT_DIR, exist_ok=True)
    W = clean.W
    for fold in args.folds:
        rules = {}
        for seed in args.seeds:
            z = dict(np.load(os.path.join(r4.VIEWS_DIR, f"fold{fold}_seed{seed}.npz")))
            rules[seed] = (v31.Rules(z, W, fold, seed), z)
        for ci in configs:
            theta = theta_of(grid[ci])
            path = os.path.join(OUT_DIR, f"fold{fold}_{theta.tag()}.json")
            if os.path.exists(path) and not args.force:
                print(f"fold {fold} {theta.tag()}: exists", flush=True)
                continue
            t_start = time.time()
            work = os.path.join(WORK, theta.tag(), f"fold{fold}")
            rb = rebuild(fold, theta, clean, t0, work)
            Wn = rb["W"]
            te = np.flatnonzero(((Wn.fold == fold) & Wn.active).to_numpy())
            res = {"theta": grid[ci], "tag": theta.tag(), "fold": fold,
                   "windows": {"kept": int(((Wn.fold == fold) & Wn.active).sum()),
                               "dropped": int((~Wn.active).sum()), "added": int(len(Wn) - len(W))},
                   "cost": rb["cost"].to_dict("records"), "runs": {},
                   "seconds_extract": round(rb["seconds_extract"], 1)}
            # every test window's outcome, for the per-attack search (0 pass, 1 alert,
            # 2 rung 4's suspected evasion)
            alerts = Wn.iloc[te][["device", "scenario", "meta_host", "window", "label", "y"]].reset_index(drop=True)
            for seed in args.seeds:
                R, zc = rules[seed]
                zn = score(fold, seed, rb, clean, zc)
                # TensorFlow's threaded float32 sums are not bit-reproducible (about 1e-7),
                # and scores saturated near 1 tie with calibration scores, so that noise alone
                # flips a few p-values. A window whose score moved by less than NOISE keeps its
                # clean score; anything the attack actually moves is far larger.
                for k in KEYS:
                    old = zn[k][:len(W)]
                    same = np.abs(old - zc[k]) < NOISE
                    old[same] = zc[k][same]
                pred = R.predict(zn, te)
                for rule in RULES:
                    alerts[f"{rule}_s{seed}"] = np.asarray(pred[rule]).astype("int8")
                rec = verdict_record(Wn, te, pred)
                if theta.is_zero():                        # the reproduction gate
                    yte, lte = Wn.y.to_numpy()[te], Wn.label.to_numpy()[te]
                    for rule in RULES:
                        got = r1.summarise(yte, (pred[rule] > 0).astype(int), lte)
                        want = pick[rule](stored[rule][(fold, seed)])
                        g4, w4 = [got[k] for k in ("tp", "fp", "fn", "tn")], [want[k] for k in ("tp", "fp", "fn", "tn")]
                        if g4 != w4:
                            dmax = {k: float(np.nanmax(np.abs(zn[k][R.te] - zc[k][R.te]))) for k in KEYS}
                            raise AssertionError(f"fold {fold} seed {seed} {rule}: theta=0 gives {g4}, "
                                                 f"stored {w4}; max score change {dmax}")
                    rec["reproduces_stored"] = True
                res["runs"][str(seed)] = rec
                print(f"fold {fold} seed {seed:>4} {theta.tag()}: " + ", ".join(
                    f"{rule} {100 * rec[rule]['tp'] / max(rec['n_attack'], 1):.2f}% / "
                    f"FP {rec[rule]['fp']}" for rule in RULES) + (" (reproduces stored)" if theta.is_zero() else ""),
                    flush=True)
            res["seconds"] = round(time.time() - t_start, 1)
            alerts.to_parquet(path[:-5] + "_alerts.parquet", index=False)
            json.dump(res, open(path, "w", encoding="utf-8"), indent=1)        # the cell is done


# ------------------------------------------------------------------ stage unitgate
def uniform_edits(theta: G.Theta) -> G.Edits:
    """theta as per-minute Edits for every attack class (apply_edits clamps the pace)."""
    e = G.Edits()
    for c in G.ATTACK_CLASSES:
        e.pace[(G.ANY, c)] = [float(theta.slow)]
        e.pad[(G.ANY, c)] = [G.MAX_IP_LEN if theta.pad == G.PAD_MAX else int(theta.pad)]
        e.split[c] = int(theta.split)
    return e


def stage_unitgate(args, clean: Clean) -> None:
    """rebuild_unit (per-capture parts, apply_edits) against the sweep's full rebuild:
    with a sweep setting as uniform edits on every attacked scenario, every test window's
    verdict must equal the saved cell's, for every seed asked."""
    import tensorflow as tf
    tf.config.threading.set_intra_op_parallelism_threads(args.threads)   # as the sweep: float order
    t0 = load_t0()
    W = clean.W
    for fold in args.folds:
        for ci in (args.configs or [15]):          # pad256_slow5_split16
            theta = theta_of(CFG["sweep"][ci])
            saved = pd.read_parquet(os.path.join(OUT_DIR, f"fold{fold}_{theta.tag()}_alerts.parquet"))
            t_start = time.time()
            rb = rebuild_unit(fold, sorted(clean.attackers), uniform_edits(theta), clean, t0,
                              os.path.join(WORK, "unitgate", f"fold{fold}"))
            Wn = rb["W"]
            te = np.flatnonzero(((Wn.fold == fold) & Wn.active).to_numpy())
            got = Wn.iloc[te][["device", "scenario", "meta_host", "window", "label", "y"]].reset_index(drop=True)
            same_keys = got.equals(saved[got.columns].astype(got.dtypes.to_dict()))
            bad = [] if same_keys else ["window set differs"]
            for seed in args.seeds:
                z = dict(np.load(os.path.join(r4.VIEWS_DIR, f"fold{fold}_seed{seed}.npz")))
                R = v31.Rules(z, W, fold, seed)
                zn = score(fold, seed, rb, clean, z)
                for k in KEYS:
                    old = zn[k][:len(W)]
                    same = np.abs(old - z[k]) < NOISE
                    old[same] = z[k][same]
                pred = R.predict(zn, te)
                for rule in RULES:
                    if same_keys and not np.array_equal(np.asarray(pred[rule]).astype("int8"),
                                                        saved[f"{rule}_s{seed}"].to_numpy()):
                        diff = np.flatnonzero(np.asarray(pred[rule]) != saved[f"{rule}_s{seed}"].to_numpy())
                        note = ""
                        if rule == "rung5":       # how far from the threshold: float noise or not
                            P = R.pvalues(zn)[te[diff]]
                            m = R.lr5.predict_proba(-np.log10(P))[:, 1] - R.thr5
                            note = f" (rung 5 margin {np.abs(m).max():.1e})"
                        bad.append(f"seed {seed} {rule}: {len(diff)} windows differ{note}")
            print(f"fold {fold} {theta.tag()}: rebuild_unit {time.time() - t_start:.0f}s, "
                  f"extract {rb['seconds_extract']:.0f}s: " + ("equals the full rebuild" if not bad else f"MISMATCH {bad}"),
                  flush=True)
            if bad:
                raise SystemExit(1)


# ------------------------------------------------------------------ stage recost
def stage_recost(clean: Clean) -> None:
    """Recompute 'bytes added' in finished cells. Cells built before the int64 fix in
    gotham_packets._cost summed uint16 lengths in 32 bits on Windows, which overflows for
    the multi-GB floods; cells without padding as much as the others. Packet sizes depend
    on padding alone (slowing and churn never resize an attacker packet), so the padding
    part of theta gives the exact figure (0 without padding)."""
    t0 = load_t0()
    memo = {}
    for p in sorted(glob.glob(os.path.join(OUT_DIR, "fold*_pad*.json"))):
        res = json.load(open(p, encoding="utf-8"))
        theta = theta_of(res["theta"])
        if not res["cost"]:
            continue
        # every cell: those without padding overflowed too (their 'bytes' and a nonzero overhead)
        fixed = {}
        for dev in clean.devices[res["fold"]]:
            key = (dev, theta.pad)
            if key not in memo:
                meta, tables = s32.load_device(dev)
                rows = []
                for c, tab in zip(meta["captures"], tables):
                    hosts = clean.attackers.get(c["scenario"], set())
                    if not hosts:
                        continue
                    per = {k: G.Theta(pad=theta.pad) for k in G.ATTACK_CLASSES}
                    _, cost = G.apply(tab, meta["names"], hosts, per, t0.get(c["scenario"], {}))
                    if len(cost):
                        cost["scenario"], cost["device"] = c["scenario"], dev
                        rows.append(cost)
                memo[key] = pd.concat(rows) if rows else pd.DataFrame()
            for r in memo[key].itertuples(index=False):
                fixed[(r.device, r.scenario, r.host, r.cls)] = (r.bytes, r.byte_overhead_pct)
        n = 0
        for x in res["cost"]:
            k = (x["device"], x["scenario"], x["host"], x["cls"])
            if k in fixed:
                x["bytes"], x["byte_overhead_pct"] = int(fixed[k][0]), float(fixed[k][1])
                n += 1
        res["recost"] = "bytes added recomputed with int64 sums"
        json.dump(res, open(p, "w", encoding="utf-8"), indent=1)
        print(f"{os.path.basename(p)}: {n} of {len(res['cost'])} cost rows recomputed", flush=True)


# ------------------------------------------------------------------ attacks
def attack_outcomes(by: dict, complete: list[str]) -> pd.DataFrame:
    """One row per (setting, fold, scenario, class, rule): how many seeds missed the attack.

    An attack is every bot of one class in one scenario, as a test fold's devices see it:
    the bots act together, so one setting applies to all of them. It is detected under a
    seed if any test window of that scenario labelled with that class alerts (for rung 4,
    an alert or 'suspected evasion'). A window is labelled with the attack whether the
    attacker sent it or a victim answered it, so a victim's alert counts as a detection."""
    rows = []
    for t in complete:
        for f, cell in by[t].items():
            A = pd.read_parquet(os.path.join(OUT_DIR, f"fold{f}_{t}_alerts.parquet"))
            A = A[A.y == 1]
            cost = pd.DataFrame(cell["cost"])
            for (sc, cls), g in A.groupby(["scenario", "label"]):
                c = cost[(cost.scenario == sc) & (cost.cls == cls)] if len(cost) else cost
                w = c["packets"] if len(c) else None
                base = {"setting": t, "fold": f, "scenario": sc, "class": cls, "windows": len(g),
                        "rate lost %": float(c.rate_loss_pct.max()) if len(c) else 0.0,
                        "bytes added %": float(np.average(c.byte_overhead_pct, weights=w)) if len(c) else 0.0,
                        "connections x": float(np.average(c.connections_factor, weights=w)) if len(c) else 1.0}
                for rule in RULES:
                    seeds = [k for k in g.columns if k.startswith(rule + "_s")]
                    missed = sum(int(not (g[k] > 0).any()) for k in seeds)
                    rows.append({**base, "rule": rule, "missed": missed, "seeds": len(seeds)})
    return pd.DataFrame(rows)


def attack_section(by: dict, complete: list[str], grid: list[str]) -> list[str]:
    if not complete or not all(os.path.exists(os.path.join(OUT_DIR, f"fold{f}_{t}_alerts.parquet"))
                               for t in complete for f in by[t]):
        return []
    O = attack_outcomes(by, complete)
    md = ["## Attacks evaded", "",
          "An attack is every bot of one class in one scenario as one test fold sees it (31 in all; "
          "the 455 Recon 'episodes' of earlier counts are mostly the scanned devices' own reply "
          "windows). Evaded = no window labelled with the attack alerts. Count of attacks missed by "
          "all 3 seeds' models (in brackets: by at least one).", ""]
    rows = []
    for t in complete:
        th = CFG["sweep"][grid.index(t)]
        row = {"setting": f"pad {th['pad']}, slow {th['slow']}, split {th['split']}"}
        for rule in RULES:
            o = O[(O.setting == t) & (O.rule == rule)]
            row[rule] = f"{int((o.missed == o.seeds).sum())} ({int((o.missed > 0).sum())}) of {len(o)}"
        rows.append(row)
    md += [pd.DataFrame(rows).to_markdown(index=False), ""]
    # the cheapest setting in the grid that evades each attack, attacker's view: least rate
    # lost, then fewest bytes added, then fewest connections
    md += ["### Cheapest setting in the grid that evades each attack (all 3 seeds)", "",
           "Order: least attack rate lost, then fewest bytes added, then fewest extra connections. "
           "'none' = no setting in the grid evades it within the class's floor.", ""]
    crow = []
    for (f, sc, cls), g in O.groupby(["fold", "scenario", "class"]):
        row = {"fold": f, "scenario": sc, "class": cls}
        for rule in RULES:
            e = g[(g.rule == rule) & (g.missed == g.seeds)].sort_values(["rate lost %", "bytes added %", "connections x"])
            if len(e):
                x = e.iloc[0]
                row[rule] = (f"{x.setting} (rate -{x['rate lost %']:.0f}%, bytes +{x['bytes added %']:.0f}%, "
                             f"conn x{x['connections x']:.1f})")
            else:
                row[rule] = "none"
        crow.append(row)
    md += [pd.DataFrame(crow).sort_values(["class", "fold"]).to_markdown(index=False), ""]
    O.to_csv(os.path.join(OUT_DIR, "attack_outcomes.csv"), index=False)
    return md + near_miss_section(by, complete)


def near_miss_section(by: dict, complete: list[str]) -> list[str]:
    """How close each attack came to evading: for every attack and rule, the setting that
    left the fewest alerting windows (worst seed), next to the clean figures. 'Detected'
    can rest on a handful of alerts among hundreds of false alarms, or on victims' reply
    windows alone, so both are shown, with the minutes from the attack's first window to
    its first alert (windows are minutes since the epoch)."""
    zero = G.Theta().tag()
    if zero not in complete:
        return []
    owners = {}                                   # (fold, scenario, class) -> attacker hosts
    for t in complete:
        for f, cell in by[t].items():
            for x in cell["cost"]:
                owners.setdefault((f, x["scenario"], x["cls"]), set()).add(int(x["host"]))
    rows = []
    for t in complete:
        for f, cell in by[t].items():
            A = pd.read_parquet(os.path.join(OUT_DIR, f"fold{f}_{t}_alerts.parquet"))
            A = A[A.y == 1]
            own_all = A.meta_host.map(ip_int)
            for (sc, cls), g in A.groupby(["scenario", "label"]):
                own = own_all.loc[g.index].isin(owners.get((f, sc, cls), set())).to_numpy()
                start = int(g.window.min())
                for rule in RULES:
                    seeds = [k for k in g.columns if k.startswith(rule + "_s")]
                    hit = [(g[k] > 0).to_numpy() for k in seeds]
                    first = [int(g.window.to_numpy()[h].min()) - start if h.any() else np.nan for h in hit]
                    rows.append({"setting": t, "fold": f, "scenario": sc, "class": cls, "rule": rule,
                                 "windows": len(g), "own windows": int(own.sum()),
                                 "alerts": min(int(h.sum()) for h in hit),
                                 "own alerts": min(int((h & own).sum()) for h in hit),
                                 "first alert min": float(np.nanmax(first)) if not np.isnan(first).all() else np.nan,
                                 "fold FP": float(np.mean([run[rule]["fp"] for run in cell["runs"].values()]))})
    N = pd.DataFrame(rows)
    N.to_csv(os.path.join(OUT_DIR, "near_misses.csv"), index=False)
    md = ["## How close each attack came", "",
          "Per attack and rule: the clean figures, then the grid setting that left the fewest alerting "
          "windows. Alerts and own alerts are the worst seed's (fewest); 'own' windows are the "
          "attacker's own hosts, the rest are victims answering; first alert is minutes from the "
          "attack's first window (latest seed); fold FP is the false alarms on that fold's benign "
          "windows (mean over seeds), for scale.", ""]
    out = []
    for (f, sc, cls, rule), g in N[N.rule != "rung3"].groupby(["fold", "scenario", "class", "rule"]):
        c = g[g.setting == zero].iloc[0]
        w = g.sort_values(["alerts", "own alerts"]).iloc[0]
        out.append({"fold": f, "scenario": sc, "class": cls, "rule": rule, "windows (own)": f"{c.windows} ({c['own windows']})",
                    "clean alerts (own)": f"{c.alerts} ({c['own alerts']})", "clean first min": c["first alert min"],
                    "fewest at": w.setting, "alerts (own)": f"{w.alerts} ({w['own alerts']})",
                    "first min": w["first alert min"], "fold FP": round(w["fold FP"])})
    out = pd.DataFrame(out)
    out["_k"] = out["alerts (own)"].str.split(" ").str[0].astype(int)
    md += [out.sort_values(["_k", "rule"]).drop(columns="_k").to_markdown(index=False), ""]
    return md


# ------------------------------------------------------------------ report
def stage_report() -> None:
    res = [json.load(open(p, encoding="utf-8")) for p in sorted(glob.glob(os.path.join(OUT_DIR, "fold*_pad*.json")))]
    if not res:
        raise SystemExit(f"no sweep results in {OUT_DIR}")
    grid = [theta_of(d).tag() for d in CFG["sweep"]]
    by = {}
    for r in res:
        by.setdefault(r["tag"], {})[r["fold"]] = r
    md = ["# Gotham: rungs 3, 4 and 5 under realizable attacks (first plan's view models)", "",
          "The attacker changes its own attack packets (padding, sending slower, opening fresh "
          "connections; src/acre/attacks/realizable/gotham_packets.py), the views are re-extracted from "
          "the changed captures, and the saved view models and the clean-fitted rules of rungs 3, 4 and 5 "
          "decide every test window. Nothing is retrained. Recall is over the test folds' attack windows "
          "after the change (slowed traffic spreads over more minutes), pooled over folds, mean of 3 seeds; "
          "'worst' is the worst fold. An episode is one attacker host, class and capture; it is detected "
          "if any of its windows alerts (for rung 4, an alert or 'suspected evasion').", ""]
    complete = [t for t in grid if t in by and len(by[t]) == 4]
    zero = G.Theta().tag()
    if zero in by:
        ok = all(run.get("reproduces_stored") for r in by[zero].values() for run in r["runs"].values())
        md += [f"**Reproduction check {'passed' if ok else 'FAILED'}:** with theta = 0 the re-extracted "
               "views give the stored rung 3, 4 and 5 confusion counts on every run present.", ""]

    def pooled(t, rule, key="tp", n="n_attack"):
        folds = by[t]
        per_seed = {}
        for f, r in folds.items():
            for sd, run in r["runs"].items():
                a = per_seed.setdefault(sd, [0, 0])
                a[0] += run[rule][key] if key in run[rule] else 0
                a[1] += run[n]
        pool = np.mean([100 * a / max(b, 1) for a, b in per_seed.values()])
        worst = min(np.mean([100 * run[rule][key] / max(run[n], 1) for run in r["runs"].values()])
                    for r in folds.values())
        return pool, worst

    rows = []
    for t in complete:
        th = CFG["sweep"][grid.index(t)]
        row = {"pad": th["pad"], "slow": th["slow"], "split": th["split"]}
        for rule in RULES:
            p, w = pooled(t, rule)
            row[f"{rule} recall"], row[f"{rule} worst"] = round(p, 2), round(w, 2)
            row[f"{rule} FPR"] = round(pooled(t, rule, "fp", "n_benign")[0], 3)
        row["rung4 evasion"] = round(pooled(t, "rung4", "evasion")[0], 2)
        rows.append(row)
    md += ["## Window recall and false alarms per setting", "", pd.DataFrame(rows).to_markdown(index=False), ""]

    # episodes per class
    erows = []
    for t in complete:
        th = CFG["sweep"][grid.index(t)]
        for rule in RULES:
            row = {"setting": f"pad {th['pad']}, slow {th['slow']}, split {th['split']}", "rule": rule}
            for a in r1.ATTACKS:
                det = np.mean([sum(r["runs"][sd][rule]["episodes_detected"][a] for r in by[t].values())
                               for sd in next(iter(by[t].values()))["runs"]])
                tot = sum(next(iter(r["runs"].values()))["n_episodes"][a] for r in by[t].values())
                row[a] = f"{det:.1f}/{tot}"
            erows.append(row)
    md += ["## Episodes detected, per class (mean over seeds / episodes)", "",
           pd.DataFrame(erows).to_markdown(index=False), ""]

    # cost per class
    crows = []
    for t in complete:
        th = CFG["sweep"][grid.index(t)]
        c = pd.DataFrame([x for r in by[t].values() for x in r["cost"]])
        if not len(c):
            continue
        for cls, g in c.groupby("cls"):
            w = g["packets"]
            crows.append({"setting": f"pad {th['pad']}, slow {th['slow']}, split {th['split']}", "class": cls,
                          "bytes added %": round(float(np.average(g.byte_overhead_pct, weights=w)), 1),
                          "rate lost %": round(float(g.rate_loss_pct.max()), 1),
                          "duration x": round(float(np.average(g.duration_factor, weights=w)), 2),
                          "connections x": round(float(np.average(g.connections_factor, weights=w)), 2),
                          "packets inserted %": round(float(np.average(g.inserted_pct, weights=w)), 1)})
    if crows:
        md += ["## What each setting costs the attacker (packet-weighted over attacks)", "",
               pd.DataFrame(crows).to_markdown(index=False), ""]
    md += attack_section(by, complete, grid)
    wins = [{"setting": t, **{f"fold {f}": f"{by[t][f]['windows']['kept']} kept, {by[t][f]['windows']['dropped']} "
                              f"dropped, {by[t][f]['windows']['added']} added" for f in sorted(by[t])}} for t in complete]
    md += ["## Test windows after the change", "", pd.DataFrame(wins).to_markdown(index=False), ""]
    if len(complete) < len(grid):
        md += [f"Settings not yet run on all 4 folds: {[t for t in grid if t not in complete]}", ""]
    open(os.path.join(r1.REPORTS, "gotham_realizable.md"), "w", encoding="utf-8").write("\n".join(md))
    json.dump(res, open(os.path.join(r1.REPORTS, "gotham_realizable.json"), "w", encoding="utf-8"), indent=1)
    print("\n".join(md))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", choices=("t0", "sweep", "recost", "report", "unitgate"), required=True)
    ap.add_argument("--folds", nargs="*", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--seeds", nargs="*", type=int, default=[42, 7, 2026])
    ap.add_argument("--configs", nargs="*", type=int, default=None, help="indices into the sweep grid")
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    clean = Clean()
    if args.stage == "t0":
        stage_t0(clean)
    elif args.stage == "sweep":
        stage_sweep(args, clean)
    elif args.stage == "recost":
        stage_recost(clean)
    elif args.stage == "unitgate":
        stage_unitgate(args, clean)
    else:
        stage_report()
    return 0


if __name__ == "__main__":
    sys.exit(main())
