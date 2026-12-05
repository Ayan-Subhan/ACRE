"""Per-minute packets of the two C2 endpoints (bot 192.168.20.10, server 192.168.33.10) by class, after the
best tier 2 edit, on fold 0 mirai-dos, every capture. Shows where the GNN's windows sit."""
import importlib.util, json, os, sys
import numpy as np, pandas as pd
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]
spec = importlib.util.spec_from_file_location("gotham_cover", os.path.join(ROOT, "scripts", "37_gotham_cover.py"))
c37 = importlib.util.module_from_spec(spec); sys.modules["gotham_cover"] = c37; spec.loader.exec_module(c37)
s35, s33, G, T = c37.s35, c37.s33, c37.G, c37.T
RUN = "fold0_seed42_mirai-dos_C2_split0_rung5_sweep"
s35.set_paths(s35.PCFG["out_dir"], "standard")
meta = json.load(open(os.path.join(s35.OUT_DIR, RUN + ".json"), encoding="utf-8"))
x = dict(np.load(os.path.join(s35.OUT_DIR, RUN + "_x.npz")))
clean, t0 = s33.Clean(), s33.load_t0()
att = s35.Attack(clean, t0, meta["fold"], meta["seed"], meta["scenario"], meta["class"], meta["split"], 4)
s = T.Twin(att.space, []).pace(s35.tfconst(x["u"])).numpy() if att.space.n_u else None
edits = att.space.edits(x, att.split, s=s)
print("edits keys:", list(edits.keys()) if isinstance(edits, dict) else type(edits))
H = {c37.ip_int("192.168.20.10"): "bot", c37.ip_int("192.168.33.10"): "srv"}
for i, (dev, k) in enumerate(att.caps):
    names = att.meta[dev]["names"]
    out, _ = G.apply_edits(att.tables[i], names, att.hosts, edits, att.t0, s35.MAX_SLOW)
    src = np.asarray(out["src"]).astype(np.int64); dst = np.asarray(out["dst"]).astype(np.int64)
    m = np.isin(src, list(H))
    if not m.any():
        continue
    df = pd.DataFrame({"h": [H[v] for v in src[m]], "w": np.asarray(out["us"])[m].astype(np.int64) // 60_000_000,
                       "lab": [names[j] for j in np.asarray(out["label_id"])[m]], "len": np.asarray(out["length"] if "length" in out else out[G.PACKET_FIELDS[7]])[m],
                       "flags": np.asarray(out["flags"] if "flags" in out else out[G.PACKET_FIELDS[8]])[m],
                       "dstH": [H.get(v, "other") for v in dst[m]]})
    print(f"\n### {dev} capture {k}: fields {G.PACKET_FIELDS}")
    piv = df.groupby(["w", "h", "lab"]).size().unstack(["h", "lab"]).fillna(0).astype(int)
    pd.set_option("display.width", 250); pd.set_option("display.max_rows", 200)
    print(piv.loc[28963760:28963805] if len(piv) else piv)
    c2 = df[df.lab.str.contains("C&C")]
    print("C2 packets in minutes 785-800:")
    print(c2[(c2.w >= 28963785) & (c2.w <= 28963800)].to_string())
