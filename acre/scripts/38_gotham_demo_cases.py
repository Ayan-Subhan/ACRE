"""The web demo's five test cases (web/server): per-window view scores of real traffic, made once
with the real extractor and the real seed 42 models of fold 0, so the demo's live rung 4
(src/acre/rung4.py) can decide every window itself.

  1 normal       clean fold 0 scores, a stretch of minutes with no attack windows
  2 malicious    clean fold 0 scores, every minute with an attack window
  3 realizable   the black-box sweep's 20x slower setting (scripts/33), re-extracted and rescored
  4 adversarial  the tier 2 white-box packet edit of merlin C2 (scripts/35), no cover: still caught
  5 evaded       merlin C2 held during floods plus 40 long-lived DNS/NTP cover flows per host
                 (scripts/37): the verified rung 4 evasion

Each case keeps the minutes with its attack windows (and a few around them) and every window in
those minutes, so false alarms are measured on the same traffic. For each window it stores the
node id, the label, and the oracle's own rung 4 and rung 5 verdicts (scripts/31's Rules); for the
rebuilt cases (3 to 5) it also stores the models' inputs: the re-extracted flow rows, packet
sequences and graph. The demo server runs the three models on those inputs; the offline scores
are kept, as offline_*, only to check it.

  python scripts/38_gotham_demo_cases.py [--cases 1 2 3 4 5]

Writes artifacts/demo/case_<n>.npz and artifacts/demo/cases.json. Heavy (cases 3 to 5 load the
models and rebuild the fold): run it alone.
"""
from __future__ import annotations

import argparse
import gc
import importlib.util
import json
import os
import sys
import time

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
from acre.rung4 import Rung4, metrics  # noqa: E402

OUT = os.path.join(ROOT, "artifacts", "demo")
FOLD, SEED = 0, 42
KEYS = ("a_lgbm_max", "a_lgbm_mean", "b_tf_max", "b_tf_mean", "c_gnn")
PAD = 4                     # distinct minutes kept around each attack minute
NORMAL_MINUTES = 120


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def stream_mask(T: pd.DataFrame, unit: np.ndarray, pad: int = PAD) -> np.ndarray:
    """Windows in the distinct minutes within ``pad`` minutes (counted over minutes that have
    windows) of a minute holding a ``unit`` window."""
    mins = np.sort(T["window"].unique())
    hot = np.isin(mins, T["window"].to_numpy()[unit])
    keep = np.zeros(len(mins), bool)
    for i in np.flatnonzero(hot):
        keep[max(0, i - pad): i + pad + 1] = True
    return T["window"].isin(mins[keep]).to_numpy()


def normal_mask(T: pd.DataFrame, n: int = NORMAL_MINUTES) -> np.ndarray:
    """The longest run of consecutive distinct minutes with no attack window, cut to ``n``."""
    g = T.groupby("window")["y"].max().sort_index()
    clean = (g == 0).to_numpy()
    best, start, run = (0, 0), 0, 0
    for i, c in enumerate(clean):
        run = run + 1 if c else 0
        if run == 1:
            start = i
        if run > best[0]:
            best = (run, start)
    mins = g.index.to_numpy()[best[1]: best[1] + min(best[0], n)]
    return T["window"].isin(mins).to_numpy()


def save_inputs(n: int, rb: dict, nodes: np.ndarray, fold: int = FOLD) -> dict:
    """The model inputs of a rebuilt capture, for the demo's live scorer: the re-extracted flow
    rows (view A), their packet-token sequences (view B) for the stream's windows on the
    changed devices, and the rebuilt graph with every node's raw host features (view C)."""
    want = np.zeros(len(rb["W"]), bool)
    want[nodes] = True
    XA, rseq, rcut, tok, prow, pnode = [], [], [], [], [], []
    off_row = off_seq = 0
    for dev, d in rb["rows"].items():
        pr = np.concatenate(d["pair_row"]).astype(np.int64)
        pw = np.concatenate(d["pair_win"]).astype(np.int64)
        k = want[pw]
        pr, pw = pr[k], pw[k]
        urows, inv = np.unique(pr, return_inverse=True)
        rs = np.asarray(d["row_seq"])[urows]
        useq, sinv = np.unique(rs[rs >= 0], return_inverse=True)
        rs2 = np.full(len(urows), -1, np.int64)
        rs2[rs >= 0] = sinv + off_seq
        XA.append(np.asarray(d["XA"])[urows])
        rseq.append(rs2)
        rcut.append(np.asarray(d["row_cut"])[urows])
        tok.append(np.asarray(d["seq_tok"])[useq])
        prow.append(inv.ravel() + off_row)
        pnode.append(pw)
        off_row += len(urows)
        off_seq += len(useq)
    Wn = rb["W"]
    side = (Wn.fold == fold).to_numpy()
    edges = {r: e[side[e[:, 0]] == side[e[:, 1]]] for r, e in rb["edges"].items()}
    arrs = {"XA": np.concatenate(XA).astype("float32"), "row_seq": np.concatenate(rseq),
            "row_cut": np.concatenate(rcut).astype("uint8"), "seq_tok": np.concatenate(tok).astype("uint8"),
            "pair_row": np.concatenate(prow), "pair_node": np.concatenate(pnode),
            "changed_devices": np.array(sorted(rb["rows"]), dtype="U"),
            "X_raw": np.asarray(rb["Xg"], "float32"), "n_nodes": np.int64(len(Wn)),
            **{f"edges_{r}": e.astype(np.int64) for r, e in edges.items()}}
    np.savez_compressed(os.path.join(OUT, f"case_{n}_inputs.npz"), **arrs)
    info = {"flow_rows": int(len(arrs["XA"])), "sequences": int(len(arrs["seq_tok"])),
            "graph_nodes": int(len(Wn)), "changed_devices": sorted(rb["rows"])}
    print(f"case {n} inputs: {info}", flush=True)
    return info


def save_case(n: int, name: str, T: pd.DataFrame, z: dict, rows: np.ndarray, unit: np.ndarray,
              oracle: dict, R4: Rung4, extra: dict, rb: dict | None = None) -> dict:
    """``rows``: indices of the case's windows into ``z`` (node ids of the clean window table,
    or of the rebuilt one ``rb``); ``T``, ``unit`` and ``oracle`` are aligned with ``rows``.
    The demo server runs the models on the inputs; the offline scores are kept only to check it."""
    order = np.lexsort((T["meta_host"].astype(str).to_numpy(), T["window"].to_numpy()))
    T, rows, unit = T.iloc[order].reset_index(drop=True), rows[order], unit[order]
    oracle = {k: np.asarray(v)[order] for k, v in oracle.items()}
    out = R4.decide_z(z, rows)[0]
    if not np.array_equal(out, oracle["rung4"]):
        bad = int((out != oracle["rung4"]).sum())
        raise AssertionError(f"case {n}: src/acre/rung4.py differs from the oracle on {bad} windows")
    arrs = {f"offline_{k}": np.asarray(z[k], "float64")[rows] for k in KEYS}
    arrs["node"] = np.asarray(rows, np.int64)
    arrs["source"] = np.array("rebuilt" if rb is not None else "clean")
    arrs.update({c: T[c].astype(str).to_numpy().astype("U") for c in ("device", "scenario", "meta_host", "label")})
    arrs.update(window=T["window"].to_numpy("int64"), y=T["y"].to_numpy("int8"), unit=unit.astype(bool),
                rung4_oracle=oracle["rung4"].astype("int8"), rung5_oracle=np.asarray(oracle["rung5"]).astype("int8"))
    os.makedirs(OUT, exist_ok=True)
    np.savez_compressed(os.path.join(OUT, f"case_{n}.npz"), **arrs)
    if rb is not None:
        extra = {**extra, "inputs": save_inputs(n, rb, np.asarray(rows, np.int64))}
    y = T["y"].to_numpy()
    rec = {"case": n, "name": name, "windows": int(len(T)), "minutes": int(T["window"].nunique()),
           "attack_windows": int(y.sum()), "unit_windows": int(unit.sum()),
           "rung4": metrics(y, out),
           "rung4_unit_detected": int((out[unit] > 0).sum()),
           "rung5_unit_detected": int((oracle["rung5"][unit] > 0).sum()), **extra}
    print(json.dumps({k: rec[k] for k in ("case", "name", "windows", "minutes", "attack_windows",
                                          "unit_windows", "rung4_unit_detected", "rung5_unit_detected")}),
          flush=True)
    return rec


def clean_cases(cases, W, z, R4, R31) -> list:
    te = R4.te
    T = W.iloc[te].reset_index(drop=True)
    pred = R31.predict(z, te)
    y = T["y"].to_numpy() == 1
    recs = []
    if 1 in cases:
        m = normal_mask(T)
        recs.append(save_case(1, "Normal traffic", T[m], z, te[m], y[m],
                              {k: pred[k][m] for k in ("rung4", "rung5")}, R4,
                              {"source": "clean fold 0 test windows"}))
    if 2 in cases:
        m = stream_mask(T, y)
        recs.append(save_case(2, "Malicious traffic", T[m], z, te[m], y[m],
                              {k: pred[k][m] for k in ("rung4", "rung5")}, R4,
                              {"source": "clean fold 0 test windows"}))
    return recs


def case_realizable(s33, W, z_clean, R4, R31) -> dict:
    """The sweep's 20x slower setting on fold 0, rebuilt from its cached extraction."""
    theta = s33.G.Theta(pad=0, slow=20.0, split=0)
    clean, t0 = s33.Clean(), s33.load_t0()
    work = os.path.join(s33.WORK, theta.tag(), f"fold{FOLD}")
    rb = s33.rebuild(FOLD, theta, clean, t0, work)
    zn = s33.score(FOLD, SEED, rb, clean, z_clean)
    for k in s33.KEYS:                           # scripts/33's noise guard
        old = zn[k][:len(W)]
        same = np.abs(old - z_clean[k]) < s33.NOISE
        old[same] = z_clean[k][same]
    Wn = rb["W"]
    te = np.flatnonzero(((Wn.fold == FOLD) & Wn.active).to_numpy())
    pred = R31.predict(zn, te)
    T = Wn.iloc[te].reset_index(drop=True)
    stored = pd.read_parquet(os.path.join(s33.OUT_DIR, f"fold{FOLD}_{theta.tag()}_alerts.parquet"))
    if not np.array_equal(np.asarray(pred["rung4"]), stored[f"rung4_s{SEED}"].to_numpy()):
        raise AssertionError("case 3: rung 4 differs from the stored sweep cell")
    y = T["y"].to_numpy() == 1
    m = stream_mask(T, y)
    return save_case(3, "Realizable traffic", T[m], zn, te[m], y[m],
                     {k: np.asarray(pred[k])[m] for k in ("rung4", "rung5")}, R4,
                     {"source": f"scripts/33 sweep setting {theta.tag()} (20x slower)"}, rb=rb)


def case_cover(c37, n, run, per_minute, hold, R4, expect, name, extra):
    s35, s33 = c37.s35, c37.s33
    s35.set_paths(s35.PCFG["out_dir"], "standard")
    meta = json.load(open(os.path.join(s35.OUT_DIR, run + ".json"), encoding="utf-8"))
    x = dict(np.load(os.path.join(s35.OUT_DIR, run + "_x.npz")))
    clean, t0 = s33.Clean(), s33.load_t0()
    import tensorflow as tf
    set_threads = tf.config.threading.set_intra_op_parallelism_threads

    def once(n):                    # a second Attack in one process: TF is already initialised
        try:
            set_threads(n)
        except RuntimeError:
            pass
    tf.config.threading.set_intra_op_parallelism_threads = once
    att = s35.Attack(clean, t0, meta["fold"], meta["seed"], meta["scenario"], meta["class"], meta["split"], 4)
    tf.config.threading.set_intra_op_parallelism_threads = set_threads
    v, st = c37.verdict(att, x, per_minute, c37.ip_int("192.168.0.2"), "Merlin C&C Communication",
                        hold=hold, shape="persist", services=("dns", "ntp"), seed=0, keep=True)
    print(json.dumps({k: v[k] for k in ("windows", "rung3", "rung4", "rung5", "rung4 benign alerts", "packets added")}),
          flush=True)
    if (v["windows"], v["rung4"]) != expect:
        raise AssertionError(f"case {n}: got {v['windows']} windows, rung 4 {v['rung4']}; expected {expect}")
    T, unit, te, pred = st["T"].reset_index(drop=True), st["unit"], st["te"], st["pred"]
    m = stream_mask(T, unit)
    rec = save_case(n, name, T[m], st["z"], te[m], unit[m],
                    {k: np.asarray(pred[k])[m] for k in ("rung4", "rung5")}, R4,
                    {**extra, "packets_added": v["packets added"], "packets_held": v["packets held"],
                     "max_delay_s": v["max delay s"]}, rb=st["rb"])
    del att, st
    gc.collect()
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", nargs="+", type=int, default=[1, 2, 3, 4, 5])
    args = ap.parse_args()
    t_start = time.time()
    c37 = _load("gotham_cover", "37_gotham_cover.py")
    s33, v31 = c37.s33, c37.s35.v31
    W = s33.Clean().W
    z = dict(np.load(os.path.join(s33.r4.VIEWS_DIR, f"fold{FOLD}_seed{SEED}.npz")))
    R4, R31 = Rung4(z, W, FOLD, SEED), v31.Rules(z, W, FOLD, SEED)
    path = os.path.join(OUT, "cases.json")
    recs = {r["case"]: r for r in (json.load(open(path, encoding="utf-8")) if os.path.exists(path) else [])}
    for r in clean_cases(args.cases, W, z, R4, R31):
        recs[r["case"]] = r
    if 3 in args.cases:
        recs[3] = case_realizable(s33, W, z, R4, R31)
        gc.collect()
    if 4 in args.cases:
        recs[4] = case_cover(c37, 4, "fold0_seed42_merlin_C2_split16_rung4_sweep", 0, False, R4, (138, 136),
                             "Realizable adversarial traffic",
                             {"source": "scripts/35 tier 2 edit fold0_seed42_merlin_C2_split16_rung4_sweep, no cover"})
    if 5 in args.cases:
        recs[5] = case_cover(c37, 5, "fold0_seed42_merlin_C2_split0_rung4_zero", 40, True, R4, (142, 0),
                             "C2 traffic that evaded",
                             {"source": "scripts/37: hold C2 during floods, 40 long-lived DNS/NTP cover flows per host"})
    os.makedirs(OUT, exist_ok=True)
    json.dump([recs[k] for k in sorted(recs)], open(path, "w", encoding="utf-8"), indent=1)
    print(f"wrote {path} in {time.time() - t_start:.0f} s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
