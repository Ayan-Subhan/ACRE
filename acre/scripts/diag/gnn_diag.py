"""Plan step 5 diagnosis: the GNN's alerting windows of fold 0 mirai-dos C2 at the best tier 2 edit
plus N DNS cover exchanges a minute. Which nodes, which host features, which neighbours drive them."""
import importlib.util, json, os, sys, time
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
spec = importlib.util.spec_from_file_location("gotham_cover", os.path.join(ROOT, "scripts", "37_gotham_cover.py"))
c37 = importlib.util.module_from_spec(spec); sys.modules["gotham_cover"] = c37; spec.loader.exec_module(c37)
s35, s33, s32, G, T = c37.s35, c37.s33, c37.s32, c37.G, c37.T
import tensorflow as tf

RUN = "fold0_seed42_mirai-dos_C2_split0_rung5_sweep"
PER_MIN = int(sys.argv[1]) if len(sys.argv) > 1 else 20
s35.set_paths(s35.PCFG["out_dir"], "standard")
meta = json.load(open(os.path.join(s35.OUT_DIR, RUN + ".json"), encoding="utf-8"))
x = dict(np.load(os.path.join(s35.OUT_DIR, RUN + "_x.npz")))
clean, t0 = s33.Clean(), s33.load_t0()
att = s35.Attack(clean, t0, meta["fold"], meta["seed"], meta["scenario"], meta["class"], meta["split"], 4)
resolver = c37.ip_int("192.168.0.2")

# --- the oracle at edit + cover (37's verdict, keeping rb, z, rows)
tw0 = T.Twin(att.space, [])
s = tw0.pace(s35.tfconst(x["u"])).numpy() if att.space.n_u else None
edits = att.space.edits(x, att.split, s=s)
dirs, costs = {}, []
by_dev = {}
for i, (dev, k) in enumerate(att.caps):
    by_dev.setdefault(dev, []).append((i, k))
for dev in att.clean.devices[att.fold]:
    if dev not in by_dev:
        dirs[dev] = s32.OUT; continue
    names = att.meta[dev]["names"]; parts = s32.load_parts(dev)
    for i, k in by_dev[dev]:
        out, cost = G.apply_edits(att.tables[i], names, att.hosts, edits, att.t0, s35.MAX_SLOW)
        out, _ = c37.add_cover(out, names, att.hosts, "Mirai C&C Communication", resolver, PER_MIN)
        ex, _ = T.trace_capture(dev, s32.names_only(names), out, att.sc)
        parts[k] = ex
    s32.write_views(s32.merge_parts(dev, names, parts), dev, att.work)
    dirs[dev] = att.work
rb = s33.assemble(att.fold, dirs, att.clean, costs, 0.0)
z, rows = att.score(rb)
Wn = rb["W"]
te = np.flatnonzero(((Wn.fold == att.fold) & Wn.active).to_numpy())
pred = att.R.predict(z, te)
T_ = Wn.iloc[te]
unit = ((T_.y == 1) & (T_.scenario == att.sc) & (T_.label == att.cls)).to_numpy()
sc = att.R.scores(z)
thrC = att.cals[2].thr
print(f"cover {PER_MIN}/min: rung4 {int((np.asarray(pred['rung4'])[unit] > 0).sum())}, view C threshold {thrC:.4g}")

X, adjs = rows["_X"], rows["_adjs"]
gnn = att.gnn_model(X, adjs)
def gscore(Xm, A=adjs):
    return tf.nn.softmax(gnn(tf.constant(Xm), A, training=False))[:, 1].numpy()
base = gscore(X)
nodes = te[unit]
hot = nodes[np.asarray(sc["C"], float)[nodes] > thrC]
ben = te[(T_.y == 0).to_numpy()]
med = np.median(X[ben], axis=0)
feats = s33.GNN_FEATS
Xg = rb["Xg"]
print(f"{len(hot)} GNN windows; benign scaled-feature median: {np.round(med, 3).tolist()}")
E = {r: rb["edges"][r] for r in ("talk", "same", "prev")}
for nd in hot:
    w = Wn.iloc[nd]
    print(f"\n== node {nd}: host {w.meta_host} window {w.window} device {w.device}; GNN {base[nd]:.4f} "
          f"(clean-run GNN {att.z_clean['c_gnn'][nd] if nd < len(att.z_clean['c_gnn']) else float('nan'):.4f})")
    print("   raw: " + ", ".join(f"{f}={Xg[nd, j]:.4g}" for j, f in enumerate(feats)))
    # occlusion: one own feature at the benign median
    occ = []
    for j, f in enumerate(feats):
        Xm = X.copy(); Xm[nd, j] = med[j]
        occ.append((gscore(Xm)[nd], f))
    occ.sort()
    print("   own feature -> benign median: " + ", ".join(f"{f} {v:.3f}" for v, f in occ[:6]))
    Xm = X.copy(); Xm[nd] = med
    print(f"   all own features -> median: {gscore(Xm)[nd]:.4f}")
    # neighbours by relation
    for r, e in E.items():
        nb = e[e[:, 0] == nd, 1]
        if not len(nb):
            continue
        desc = [f"{Wn.meta_host.iloc[b]}@{Wn.window.iloc[b]} y={Wn.y.iloc[b]} gnn={base[b]:.3f}" for b in nb[:8]]
        Xm = X.copy(); Xm[nb] = med
        print(f"   {r}: {len(nb)} neighbours; all -> median gives {gscore(Xm)[nd]:.4f}; " + "; ".join(desc))
    # cut each relation into the node (diagnostic only)
    for ri, r in enumerate(("talk", "same", "prev")):
        e = rb["edges"][r]; keep = e[:, 0] != nd
        A2 = list(adjs)
        A2[ri] = s35.c29.adjacency(e[keep], (Wn.fold == att.fold).to_numpy(), len(Wn))[0]
        print(f"   without {r} edges into it: {gscore(X, A2)[nd]:.4f}")

print("\n== breakdown (alerting windows of the unit, margins logit s - logit t)")
bd = att.breakdown(z, nodes, T_[unit], {r: np.asarray(pred[r])[unit] for r in s35.RULES})
for k, v in bd.items():
    if k != "alerting_windows":
        print(f"   {k}: {v}")
for w in bd["alerting_windows"]:
    print("   ", w)
# the unit's nodes per host: how many, label mix of each host's windows in the C2 minutes
own = np.array([c37.ip_int(h) in att.hosts for h in Wn.meta_host.astype(str)], bool)
print("\n== unit nodes by host:", T_[unit].meta_host.value_counts().to_dict())
# GNN gradient wrt the scaled inputs: sum of logit over the unit's nodes, at attacker nodes
Xv = tf.Variable(X)
with tf.GradientTape() as tp:
    lg = gnn(Xv, adjs, training=False)
    L = tf.reduce_sum(tf.gather(lg[:, 1] - lg[:, 0], hot))
g = tp.gradient(L, Xv).numpy()
nz = np.flatnonzero(np.abs(g).sum(1) > 0)
print(f"\n== d(sum hot logits)/dX: {len(nz)} nodes with a gradient")
for b in nz[np.argsort(-np.abs(g[nz]).sum(1))][:8]:
    print(f"   {Wn.meta_host.iloc[b]}@{Wn.window.iloc[b]} y={Wn.y.iloc[b]} label={Wn.label.iloc[b]}: " +
          ", ".join(f"{f} {g[b, j]:+.2f}" for j, f in enumerate(feats) if abs(g[b, j]) > 0.05) +
          f" | x=" + ", ".join(f"{f}={Xg[b, j]:.3g}" for j, f in enumerate(feats)))
