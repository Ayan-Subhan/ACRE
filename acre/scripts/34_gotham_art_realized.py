"""The ART attacks of scripts/30, realized as packet changes (tier 1, ``art_realized``).

    python scripts/30_gotham_art_views.py --stage a --save-adv ...   (the edits, first)
    python scripts/34_gotham_art_realized.py --stage realize --folds 0 1 2 3 --seeds 42
    python scripts/34_gotham_art_realized.py --stage report

scripts/30 edits the inputs of one view model at a time and scripts/31 judges the result
with rungs 3, 4 and 5: feature space, with no check that a capture could show it. Here the
same edits are read as demands on the attacker's packets (src/acre/attacks/realizable/
gotham_realize.py): a larger size bin is padding on that packet, a longer duration or
fewer packets per minute is a slower send schedule, a higher PSH count is PSH on data
segments. Whatever no attacker can do (fewer or smaller packets, a reversed direction, the
victim's side of a connection) is counted in the ledger and left out. The resulting
packets are re-extracted (scripts/33 ``rebuild_unit``), scored by all three saved view
models, and judged by the clean-fitted rules of rungs 3, 4 and 5, exactly as the sweep.

One cell per (fold, seed, view pattern, attack, eps). The view pattern is the view whose
ART edits were realized (A, B or C), or ABC: the three PGD edits together. The model of
the same seed that ART attacked judges the result.

Outputs: artifacts/adversarial_gotham_art_real/<cell>.json (+ _alerts.parquet,
_ledger.csv) and artifacts/reports/gotham_art_realized.{md,json}.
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
from collections import defaultdict

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


s33 = _load("realizable", "33_gotham_realizable.py")
a30 = _load("art_views", "30_gotham_art_views.py")
G, s32, c26, c29, r1, v31 = s33.G, s33.s32, s33.c26, s33.c29, s33.r1, s33.v31
from acre.attacks.realizable import gotham_realize as R  # noqa: E402

OUT_DIR = os.path.join(s33.f25.ROOT, "artifacts", "adversarial_gotham_art_real")
WORK = os.path.join(s33.WORK, "art_realized")
RULES = s33.RULES
# what tier 1 realizes: (view, attack, eps); ABC joins the three PGD edits at one B eps
GRID = ([("a", a, 0.1) for a in ("fgsm", "bim", "pgd")] + [("a", "deepfool", None)]
        + [("b", a, e) for a in ("fgsm", "bim", "pgd") for e in (0.1, 1.0)] + [("b", "deepfool", None)]
        + [("c", a, 0.1) for a in ("fgsm", "bim", "pgd")]
        + [("abc", "pgd", 0.1), ("abc", "pgd", 1.0)])
PGD_ONLY = [g for g in GRID if g[1] == "pgd"]


def ip_int(s: str) -> int:
    return int.from_bytes(socket.inet_aton(s), "big")


def cell_tag(view, attack, eps):
    return f"{view}_{attack}_" + ("df" if attack == "deepfool" else f"eps{eps:g}")


# ------------------------------------------------------------------ who is each row
class Rows:
    """Identity of the causal rows (scripts/26 prep) of the test fold's attack devices:
    global row -> device, scenario, connection key and the window it stands at."""

    def __init__(self, clean: "s33.Clean", fold: int):
        W = clean.W
        fold_of = W.drop_duplicates("device").set_index("device")["fold"].to_dict()
        base, rbase = 0, {}
        for path in sorted(glob.glob(os.path.join(c26.OUT, "flows", "*.parquet"))):
            dev = os.path.basename(path)[:-8]
            if dev not in fold_of:
                continue
            n_mid = pq.ParquetFile(os.path.join(c26.OUT, "snaps", dev + ".parquet")).metadata.num_rows
            n_fin = pq.ParquetFile(path).metadata.num_rows
            rbase[dev] = (base, n_mid, n_fin)
            base += n_mid + n_fin
        self.n_rows = base
        parts = []
        for dev in clean.devices[fold]:
            b, n_mid, n_fin = rbase[dev]
            f = pd.read_parquet(os.path.join(c26.OUT, "flows", dev + ".parquet"),
                                columns=["flow_id", "scenario", "proto", "meta_src", "meta_dst",
                                         "meta_sport", "meta_dport", "last_window", "label"])
            s = pd.read_parquet(os.path.join(c26.OUT, "snaps", dev + ".parquet"), columns=["flow_id", "window"])
            assert len(s) == n_mid and len(f) == n_fin
            ids = np.r_[s.flow_id.to_numpy(), f.flow_id.to_numpy()]
            win = np.r_[s.window.to_numpy(), f.last_window.to_numpy()]
            F = f.set_index("flow_id").loc[ids]
            src = np.array([ip_int(x) for x in F.meta_src])
            dst = np.array([ip_int(x) for x in F.meta_dst])
            keys = G.conn_keys({"src": src, "dst": dst, "sport": F.meta_sport.to_numpy(),
                                "dport": F.meta_dport.to_numpy(), "proto": F.proto.to_numpy()})
            # the numbering is scripts/26 prep's: check it on the device's final rows
            XA = np.load(os.path.join(c26.FV, "XA.npy"), mmap_mode="r")
            fin = pd.read_parquet(os.path.join(c26.OUT, "flows", dev + ".parquet"), columns=c26.FEATS).to_numpy("float32")
            k = np.linspace(0, n_fin - 1, min(n_fin, 2000)).astype(int)
            assert np.array_equal(np.asarray(XA[b + n_mid + k, :len(c26.FEATS)]), fin[k]), f"{dev}: row numbering"
            parts.append(pd.DataFrame({"row": b + np.arange(n_mid + n_fin), "device": dev,
                                       "scenario": F.scenario.to_numpy(), "window": win,
                                       "key": list(keys)}))
        self.T = pd.concat(parts, ignore_index=True).set_index("row")

    def get(self, rows):
        return self.T.loc[rows]


def traffic_of(clean, fold) -> dict:
    """scenario -> gotham_realize.Traffic over the fold's attacked captures."""
    out = defaultdict(R.Traffic)
    for dev in clean.devices[fold]:
        meta = json.load(open(os.path.join(s32.CACHE, dev, "meta.json"), encoding="utf-8"))
        for k, c in enumerate(meta["captures"]):
            hosts = clean.attackers.get(c["scenario"])
            if hosts:
                out[c["scenario"]].add_capture(dev, s33.load_capture(dev, k), meta["names"], hosts)
    return out


def c_scaling(clean, fold):
    """scripts/30 view C's scaling of the 13 GNN inputs (fitted on the fold's training)."""
    W = clean.W
    feats = json.load(open(os.path.join(c26.OUT, "windows_rung1_features.json"), encoding="utf-8"))
    idx = {f: i for i, f in enumerate(feats)}
    cols = list(range(11)) + [idx["gap_absent"], idx["ipt_absent"]]
    log_cols = np.array([not f.startswith(r1.NO_LOG) for f in feats])[cols]
    X = W[feats].to_numpy("float32")[:, cols].astype("float64")
    tr = np.flatnonzero(((W.fold != fold) & ~W.late).to_numpy())
    T = X[tr].copy()
    T[:, log_cols] = np.sign(T[:, log_cols]) * np.log1p(np.abs(T[:, log_cols]))
    lo, hi = np.nanmin(T, axis=0), np.nanmax(T, axis=0)
    return lo, np.where(hi > lo, hi - lo, 1.0), log_cols


# ------------------------------------------------------------------ demands
def demands_of(view, attack, eps, fold, seed, rows: Rows, traffic, clean, t0, scal) -> dict:
    """scenario -> gotham_realize.Demands, from one ART cell's saved edits."""
    dem = {}

    def D(sc):
        if sc not in dem:
            dem[sc] = R.Demands(t0.get(sc, {}))
        return dem[sc]

    path = a30.adv_path(a30.cell_path(fold, seed, view, attack, eps))
    if not os.path.exists(path):
        raise SystemExit(f"{os.path.basename(path)} missing: run scripts/30 --stage {view} --save-adv first")
    z = np.load(path)
    if view == "a":
        Id = rows.get(z["rows"])
        X, Xa, inv = z["X"], z["X_adv"], z["inv"]
        sc_all = Id.scenario.to_numpy()
        keys = [tuple(int(v) for v in k) for k in Id.key]
        for sc in np.unique(sc_all):
            m = np.flatnonzero(sc_all == sc)
            D(sc).flow_rows([keys[i] for i in m], Id.window.to_numpy()[m].astype("int64"),
                            X[inv[m], :21].astype("float64"), Xa[inv[m], :21].astype("float64"), traffic[sc])
    elif view == "b":
        Id = rows.get(z["rows"])
        tok, tok_a, inv = z["tok"], z["tok_adv"], z["inv"]
        # each connection once, at its longest cut (the most tokens); its edits are kept
        df = pd.DataFrame({"i": np.arange(len(inv)), "key": list(Id.key), "sc": Id.scenario.to_numpy(),
                           "n": tok[inv][:, :, R.MASK].sum(axis=1)})
        for _, r in df.sort_values("n").drop_duplicates("key", keep="last").iterrows():
            D(r.sc).tokens(tuple(int(v) for v in r.key), tok[inv[r.i]], tok_a[inv[r.i]], traffic[r.sc])
    else:
        lo, span, log_cols = scal
        nodes = z["nodes"]
        X = R.unscale(z["X"], lo, span, log_cols)[:, :11]
        Xa = R.unscale(z["X_adv"], lo, span, log_cols)[:, :11]
        Wn = clean.W.iloc[nodes]
        for i, (dev, sc, host, w, lab) in enumerate(zip(Wn.device, Wn.scenario, Wn.meta_host, Wn.window, Wn.label)):
            D(sc).host_window(ip_int(host), lab, dev, int(w), X[i], Xa[i], traffic[sc])
    return dem


def merge_demands(parts: list[dict]) -> dict:
    """ABC: the demands of several cells as one change, per scenario."""
    out = {}
    for d in parts:
        for sc, x in d.items():
            if sc not in out:
                out[sc] = x
                continue
            y = out[sc]
            for k, v in x.pace.items():
                y.pace[k] += v
            for k, v in x.host_pad.items():
                y.host_pad[k] += v
            for k, m in x.conn_pkt_pad.items():
                for j, b in m.items():
                    y.conn_pkt_pad[k][j] = max(y.conn_pkt_pad[k].get(j, 0), b)
            for k, v in x.conn_pkt_psh.items():
                y.conn_pkt_psh[k] |= v
            for k, v in x.split.items():
                y.split[k] += v
            for k, v in x.spoof.items():
                y.spoof[k] += v
            for k, v in x.ledger.asked.items():
                y.ledger.asked[k] += v
            for k, v in x.ledger.feasible.items():
                y.ledger.feasible[k] += v
            for k, v in x.ledger.why.items():
                y.ledger.why[k] += v
    return out


# ------------------------------------------------------------------ stage realize
def stage_realize(args) -> None:
    import tensorflow as tf
    tf.config.threading.set_intra_op_parallelism_threads(args.threads)
    clean = s33.Clean()
    t0 = s33.load_t0()
    W = clean.W
    os.makedirs(OUT_DIR, exist_ok=True)
    grid = PGD_ONLY if args.pgd_only else GRID
    if args.views:
        grid = [g for g in grid if g[0] in args.views]
    for fold in args.folds:
        rows = traffic = None
        scal = c_scaling(clean, fold)
        for seed in args.seeds:
            z = dict(np.load(os.path.join(s33.r4.VIEWS_DIR, f"fold{fold}_seed{seed}.npz")))
            Rl = None
            for view, attack, eps in grid:
                tag = cell_tag(view, attack, eps)
                path = os.path.join(OUT_DIR, f"fold{fold}_seed{seed}_{tag}.json")
                if os.path.exists(path) and not args.force:
                    print(f"fold {fold} seed {seed} {tag}: exists", flush=True)
                    continue
                if rows is None:
                    rows, traffic = Rows(clean, fold), traffic_of(clean, fold)
                if Rl is None:
                    Rl = v31.Rules(z, W, fold, seed)
                t_start = time.time()
                if view == "abc":
                    dem = merge_demands([demands_of(v, "pgd", e, fold, seed, rows, traffic, clean, t0, scal)
                                         for v, e in (("a", 0.1), ("b", eps), ("c", 0.1))])
                else:
                    dem = demands_of(view, attack, eps, fold, seed, rows, traffic, clean, t0, scal)
                edits = {sc: d.edits() for sc, d in dem.items()}
                ledger = R.Ledger()
                for d in dem.values():
                    for k, v in d.ledger.asked.items():
                        ledger.asked[k] += v
                    for k, v in d.ledger.feasible.items():
                        ledger.feasible[k] += v
                    for k, v in d.ledger.why.items():
                        ledger.why[k] += v
                rb = s33.rebuild_unit(fold, sorted(edits), edits, clean, t0, os.path.join(WORK, f"fold{fold}"))
                Wn = rb["W"]
                te = np.flatnonzero(((Wn.fold == fold) & Wn.active).to_numpy())
                zn = s33.score(fold, seed, rb, clean, z)
                for k in s33.KEYS:
                    old = zn[k][:len(W)]
                    same = np.abs(old - z[k]) < s33.NOISE
                    old[same] = z[k][same]
                pred = Rl.predict(zn, te)
                rec = s33.verdict_record(Wn, te, pred)
                alerts = Wn.iloc[te][["device", "scenario", "meta_host", "window", "label", "y"]].reset_index(drop=True)
                for rule in RULES:
                    alerts[rule] = np.asarray(pred[rule]).astype("int8")
                n_edit = {"pace minutes": int(sum((np.asarray(v) > 1).sum() for e in edits.values() for v in e.pace.values())),
                          "padded connections": int(sum(len(e.conn_pkt_pad) for e in edits.values())),
                          "padded host minutes": int(sum((np.asarray(v) > 0).sum() for e in edits.values() for v in e.pad.values())),
                          "PSH connections": int(sum(len(e.conn_pkt_psh) for e in edits.values())),
                          "spoofed host minutes": int(sum((np.asarray(v) > 1).sum() for e in edits.values() for v in e.spoof.values())),
                          "split": {sc: e.split for sc, e in edits.items() if e.split}}
                res = {"fold": fold, "seed": seed, "view": view, "attack": attack, "eps": eps, "tag": tag,
                       "edits": n_edit, "run": rec, "cost": rb["cost"].to_dict("records"),
                       "windows": {"kept": int(((Wn.fold == fold) & Wn.active).sum()),
                                   "dropped": int((~Wn.active).sum()), "added": int(len(Wn) - len(W))},
                       "seconds_extract": round(rb["seconds_extract"], 1),
                       "seconds": round(time.time() - t_start, 1)}
                alerts.to_parquet(path[:-5] + "_alerts.parquet", index=False)
                ledger.frame().to_csv(path[:-5] + "_ledger.csv", index=False)
                ledger.reasons().to_csv(path[:-5] + "_reasons.csv", index=False)
                json.dump(res, open(path, "w", encoding="utf-8"), indent=1)
                L = ledger.frame()
                feas = 100.0 * L.feasible.sum() / max(L.edits.sum(), 1) if len(L) else 0.0
                print(f"fold {fold} seed {seed:>4} {tag}: {feas:.1f}% of {int(L.edits.sum()) if len(L) else 0:,} "
                      f"feature edits realizable; " + ", ".join(
                          f"{rule} {100 * rec[rule]['tp'] / max(rec['n_attack'], 1):.2f}% / FP {rec[rule]['fp']}"
                          for rule in RULES) + f" ({res['seconds']:.0f}s)", flush=True)


# ------------------------------------------------------------------ stage report
def feature_space(view, attack, eps) -> dict:
    """scripts/31's feature-space result for the same attack: rule -> (tp, n_attack) per
    (fold, seed). View B is its projected (valid-token) reading."""
    d = json.load(open(os.path.join(r1.REPORTS, "gotham_art_rung45.json"), encoding="utf-8"))
    if attack == "deepfool":
        key = "deepfool|" + ("projected" if view in ("b", "abc") else "feature")
    else:
        key = f"{attack}|B eps {(eps if view in ('b', 'abc') else 0.1):g}|" + ("projected" if view in ("b", "abc") else "feature")
    pat = view.upper()
    out = {}
    for r in d["runs"]:
        a = r["attacks"].get(key, {}).get(pat)
        if a:
            out[(r["fold"], r["seed"])] = {rule: (a[rule]["tp"], r["n_attack"]) for rule in RULES}
    return out


def evaded(alerts: pd.DataFrame) -> dict:
    """rule -> attacks (scenario, class) of the fold with no alerting window."""
    A = alerts[alerts.y == 1]
    return {rule: int((A.groupby(["scenario", "label"])[rule].max() == 0).sum()) for rule in RULES} |         {"attacks": int(A.groupby(["scenario", "label"]).ngroups)}


def stage_report() -> None:
    res = [json.load(open(p, encoding="utf-8")) for p in sorted(glob.glob(os.path.join(OUT_DIR, "fold*_seed*.json")))]
    if not res:
        raise SystemExit(f"no tier 1 cells in {OUT_DIR}")
    md = ["# Gotham: the ART attacks of scripts/30, realized as packet changes (tier 1)", "",
          "Each ART edit of scripts/30 is read as a demand on the attacker's own packets "
          "(src/acre/attacks/realizable/gotham_realize.py): padding (per packet or per minute), a slower "
          "send schedule per minute, PSH on data segments, churn, and, for floods only, forged source "
          "addresses. Demands no attacker can meet are counted, not approximated. The changed packets are "
          "re-extracted, scored by all three saved view models and judged by the clean-fitted rules of "
          "rungs 3, 4 and 5 (scripts/34). 'Feature space' is the same attack in scripts/31, where the edits "
          "reach the model directly (view B: its projected, valid-token reading). Recall is pooled over "
          "the folds present, per seed, then averaged; 'evaded' counts attacks (every bot of one class in "
          "one scenario) with no alerting window, summed over folds.", ""]
    groups = defaultdict(list)
    for r in res:
        groups[(r["view"], r["attack"], r["eps"])].append(r)
    rows, led_rows = [], []
    for (view, attack, eps), rs in sorted(groups.items(), key=lambda x: (x[0][0], x[0][1], x[0][2] or 0)):
        fs = feature_space(view, attack, eps)
        row = {"view": view.upper(), "attack": attack, "eps": "-" if eps is None else eps,
               "folds x seeds": len(rs)}
        L = pd.concat([pd.read_csv(os.path.join(OUT_DIR, f"fold{r['fold']}_seed{r['seed']}_{r['tag']}_ledger.csv"))
                       for r in rs])
        if len(L):
            row["edits realizable %"] = round(100 * L.feasible.sum() / max(L.edits.sum(), 1), 1)
            g = L.groupby(["view", "feature"])[["edits", "feasible"]].sum().reset_index()
            for x in g.itertuples(index=False):
                led_rows.append({"pattern": view.upper(), "attack": attack, "eps": eps, "view": x.view,
                                 "feature": x.feature, "edits": int(x.edits),
                                 "realizable %": round(100 * x.feasible / max(x.edits, 1), 1)})
        ev = defaultdict(int)
        for r in rs:
            e = evaded(pd.read_parquet(os.path.join(OUT_DIR, f"fold{r['fold']}_seed{r['seed']}_{r['tag']}_alerts.parquet")))
            for k, v in e.items():
                ev[k] += v
        for rule in RULES:
            by_seed = defaultdict(lambda: [0, 0, 0, 0])
            for r in rs:
                a = by_seed[r["seed"]]
                a[0] += r["run"][rule]["tp"]
                a[1] += r["run"]["n_attack"]
                f = fs.get((r["fold"], r["seed"]))
                if f:
                    a[2] += f[rule][0]
                    a[3] += f[rule][1]
            row[f"{rule} feature"] = round(np.mean([100 * a[2] / a[3] for a in by_seed.values() if a[3]]), 2)                 if any(a[3] for a in by_seed.values()) else np.nan
            row[f"{rule} realized"] = round(np.mean([100 * a[0] / max(a[1], 1) for a in by_seed.values()]), 2)
            row[f"{rule} evaded"] = f"{ev[rule]}/{ev['attacks']}"
        rows.append(row)
    md += ["## Recall: feature space against realized", "", pd.DataFrame(rows).to_markdown(index=False), ""]
    if led_rows:
        Lr = pd.DataFrame(led_rows)
        md += ["## Which ART edits a capture can show", "",
               "Per pattern and attack, the share of the feature edits ART made that the attacker's packets "
               "can follow (ledger of gotham_realize.Demands), by the view and feature edited:", "",
               Lr.pivot_table(index=["view", "feature"], columns=["pattern", "attack", "eps"],
                              values="realizable %", aggfunc="first").round(1).to_markdown(), ""]
        reasons = pd.concat([pd.read_csv(p) for p in glob.glob(os.path.join(OUT_DIR, "*_reasons.csv"))
                             if os.path.getsize(p) > 2], ignore_index=True)
        if len(reasons):
            md += ["Why the rest cannot be realized (edits, over every cell):", "",
                   reasons.groupby(["view", "reason"]).edits.sum().sort_values(ascending=False)
                   .reset_index().to_markdown(index=False), ""]
    cost = pd.DataFrame([dict(x, view=r["view"], attack=r["attack"], eps=r["eps"]) for r in res for x in r["cost"]])
    if len(cost):
        w = cost["packets"]
        cost["w_bytes"] = cost.byte_overhead_pct * w
        c = cost.groupby(["view", "attack", "eps", "cls"], dropna=False).agg(
            packets=("packets", "sum"), bytes=("w_bytes", "sum"), rate=("rate_loss_pct", "max"),
            dur=("duration_factor", "max"), spoof=("spoofed_sources", "max"),
            psh=("flags_changed_pct", "max")).reset_index()
        c["bytes added %"] = (c.bytes / c.packets).round(1)
        md += ["## What the realized edits cost the attacker", "",
               c[["view", "attack", "eps", "cls", "bytes added %", "rate", "dur", "spoof", "psh"]]
               .rename(columns={"rate": "worst minute's rate lost %", "dur": "duration x (max)",
                                "spoof": "sources (max)", "psh": "PSH set on % of packets (max)"})
               .to_markdown(index=False), ""]
    open(os.path.join(r1.REPORTS, "gotham_art_realized.md"), "w", encoding="utf-8").write("\n".join(md))
    json.dump(res, open(os.path.join(r1.REPORTS, "gotham_art_realized.json"), "w", encoding="utf-8"), indent=1)
    print("\n".join(md))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", choices=("realize", "report"), required=True)
    ap.add_argument("--folds", nargs="*", type=int, default=[0, 1, 2, 3])
    ap.add_argument("--seeds", nargs="*", type=int, default=[42])
    ap.add_argument("--views", nargs="*", default=[])
    ap.add_argument("--pgd-only", action="store_true")
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if args.stage == "realize":
        stage_realize(args)
    else:
        stage_report()
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
