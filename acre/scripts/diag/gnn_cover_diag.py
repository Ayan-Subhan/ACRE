"""Why the GNN still flags windows under shaped cover (scripts/37): for one run and one cover
setting, every attack window rung 4 still flags, with its own view C features beside the same
host's clean-run values, its neighbours by relation, and the GNN score with each relation's edges
into it cut (diagnostic only).

  python scripts/diag/gnn_cover_diag.py --run fold0_seed42_merlin_C2_split16_rung4_sweep \
      --class-name "Merlin C&C Communication" --per-minute 60 --hold 1 --shape persist --services dns+ntp
"""
import argparse, importlib.util, json, os, sys
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
spec = importlib.util.spec_from_file_location("gotham_cover", os.path.join(ROOT, "scripts", "37_gotham_cover.py"))
c37 = importlib.util.module_from_spec(spec); sys.modules["gotham_cover"] = c37; spec.loader.exec_module(c37)
s35, s33 = c37.s35, c37.s33
import tensorflow as tf

ap = argparse.ArgumentParser()
ap.add_argument("--run", required=True)
ap.add_argument("--class-name", default="Mirai C&C Communication")
ap.add_argument("--per-minute", type=int, default=60)
ap.add_argument("--hold", type=int, default=1)
ap.add_argument("--shape", default="persist")
ap.add_argument("--services", default="dns+ntp")
ap.add_argument("--ramp", type=int, default=0)
ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--span", default="all")
a = ap.parse_args()

s35.set_paths(s35.PCFG["out_dir"], "standard")
meta = json.load(open(os.path.join(s35.OUT_DIR, a.run + ".json"), encoding="utf-8"))
x = dict(np.load(os.path.join(s35.OUT_DIR, a.run + "_x.npz")))
clean, t0 = s33.Clean(), s33.load_t0()
att = s35.Attack(clean, t0, meta["fold"], meta["seed"], meta["scenario"], meta["class"], meta["split"], 4)
v, st = c37.verdict(att, x, a.per_minute, c37.ip_int("192.168.0.2"), a.class_name, hold=bool(a.hold),
                    shape=a.shape, services=tuple(a.services.split("+")), seed=a.seed, ramp=a.ramp, keep=True, span_all=a.span == "all")
print({k: v[k] for k in ("rung4", "rung5", "view_A", "view_B", "view_C", "rung4 benign alerts", "resolver windows alerting (rung 4 / 5)", "rung4 alerts on attacker hosts' benign windows", "rung4 alerting windows (all)")})

rb, z, rows, te, T_, unit = st["rb"], st["z"], st["rows"], st["te"], st["T"], st["unit"]
Wn, Xg, feats = rb["W"], rb["Xg"], s33.GNN_FEATS
X, adjs = rows["_X"], rows["_adjs"]
gnn = att.gnn_model(X, adjs)
def gscore(Xm, A=adjs):
    return tf.nn.softmax(gnn(tf.constant(Xm), A, training=False))[:, 1].numpy()
base = gscore(X)
sc = att.R.scores(z)
thrC = att.cals[2].thr
ben = te[(T_.y == 0).to_numpy()]
med = np.median(X[ben], axis=0)
p4 = np.asarray(st["pred"]["rung4"])
hot = te[unit & (p4 > 0)]
hot = hot[np.argsort(-np.asarray(sc["C"], float)[hot])]
# the clean run's windows, to compare a hot window's features with the same host-minute unattacked
Wc = att.clean.W
ckey = {(h, w): i for i, (h, w) in enumerate(zip(Wc.meta_host.astype(str), Wc.window))}
E = {r: rb["edges"][r] for r in ("talk", "same", "prev")}
print(f"view C threshold {thrC:.4g}; {len(hot)} rung 4 windows")
for nd in hot[:6]:
    w = Wn.iloc[nd]
    print(f"\n== {w.meta_host}@{w.window} label={w.label} device={w.device}: GNN {base[nd]:.4f}, "
          f"C score {np.asarray(sc['C'], float)[nd]:.4g}")
    print("   now:   " + ", ".join(f"{f}={Xg[nd, j]:.4g}" for j, f in enumerate(feats)))
    ci = ckey.get((str(w.meta_host), w.window))
    if ci is not None:
        print("   clean: " + ", ".join(f"{f}={att.clean.Xg[ci, j]:.4g}" for j, f in enumerate(feats)))
    occ = []
    for j, f in enumerate(feats):
        Xm = X.copy(); Xm[nd, j] = med[j]
        occ.append((gscore(Xm)[nd], f))
    occ.sort()
    print("   own feature -> benign median: " + ", ".join(f"{f} {s:.3f}" for s, f in occ[:5]))
    for r, e in E.items():
        nb = e[e[:, 0] == nd, 1]
        if not len(nb):
            continue
        Xm = X.copy(); Xm[nb] = med
        desc = [f"{Wn.meta_host.iloc[b]}@{Wn.window.iloc[b]} {Wn.label.iloc[b]} gnn={base[b]:.3f}" for b in nb[:6]]
        print(f"   {r}: {len(nb)} neighbours (to median: {gscore(Xm)[nd]:.4f}); " + "; ".join(desc))
    for ri, r in enumerate(("talk", "same", "prev")):
        e = rb["edges"][r]; keep = e[:, 0] != nd
        A2 = list(adjs)
        A2[ri] = s35.c29.adjacency(e[keep], (Wn.fold == att.fold).to_numpy(), len(Wn))[0]
        print(f"   without {r} edges into it: {gscore(X, A2)[nd]:.4f}")
