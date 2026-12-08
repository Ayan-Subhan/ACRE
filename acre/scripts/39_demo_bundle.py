"""Pack everything the live demo (web/server) and its tests need, beyond the git repository, into
one archive: the demo bundle that CI and the deployed Space download from a GitHub Release.

The bundle mirrors the repository layout, so extracting it at the repository root puts every file
where the code already looks for it:

  acre/data/processed/gotham/          window table, its feature list, view C's graph
  acre/data/processed/gotham/flowviews_causal/
                                       the clean causal flow rows (views A and B) of every window the
                                       test cases score from the clean extraction, re-indexed so the
                                       arrays hold only those rows (the full set is 1.9 GB)
  acre/artifacts/models/gotham_views_firstplan/
                                       fold 0, seed 42's LightGBM, Transformer and GNN, and every
                                       fold and seed's saved outputs (rung 4's calibration and its gate)
  acre/artifacts/demo/                 the five test cases and their model inputs (scripts/38)
  acre/artifacts/adversarial_gotham_real/
                                       the sweep's attack table (dashboard) and clean verdicts (gate)

  python scripts/39_demo_bundle.py [--out ../demo-bundle.tar.gz]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import tarfile
import tempfile

import numpy as np
import pandas as pd

ACRE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ACRE, "data", "processed", "gotham")
FV = os.path.join(DATA, "flowviews_causal")
VIEWS = os.path.join(ACRE, "artifacts", "models", "gotham_views_firstplan")
DEMO = os.path.join(ACRE, "artifacts", "demo")
REAL = os.path.join(ACRE, "artifacts", "adversarial_gotham_real")


def clean_nodes() -> np.ndarray:
    """Window ids whose flow rows come from the clean extraction in some test case."""
    nodes = []
    for f in sorted(glob.glob(os.path.join(DEMO, "case_[0-9].npz"))):
        d = np.load(f)
        node = d["node"]
        if str(d["source"]) == "clean":
            nodes.append(node)
        else:
            x = np.load(f.replace(".npz", "_inputs.npz"))
            nodes.append(node[~np.isin(d["device"], x["changed_devices"])])
    return np.unique(np.concatenate(nodes))


def compact_flows(dst: str) -> dict:
    """The clean flow rows of those windows, with pair_row and row_seq re-indexed."""
    g = lambda n: np.load(os.path.join(FV, n + ".npy"), mmap_mode="r")  # noqa: E731
    pr, pw = np.asarray(g("pair_row")), np.asarray(g("pair_win"))
    keep = np.isin(pw, clean_nodes())
    pr, pw = pr[keep], pw[keep]
    rows, new_pr = np.unique(pr, return_inverse=True)
    rseq = np.asarray(g("row_seq"))[rows]
    seqs, new_seq = np.unique(rseq[rseq >= 0], return_inverse=True)
    rseq2 = np.full(len(rows), -1, rseq.dtype)
    rseq2[rseq >= 0] = new_seq
    os.makedirs(dst, exist_ok=True)
    out = {"XA": np.asarray(g("XA")[rows]), "row_cut": np.asarray(g("row_cut"))[rows],
           "row_seq": rseq2, "seq_tok": np.asarray(g("seq_tok")[seqs]),
           "pair_row": new_pr.astype(pr.dtype), "pair_win": pw}
    for name, arr in out.items():
        np.save(os.path.join(dst, name + ".npy"), arr)
    return {"flow_rows": int(len(rows)), "sequences": int(len(seqs)), "pairs": int(len(pw))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.path.dirname(ACRE), "demo-bundle.tar.gz"))
    args = ap.parse_args()
    stage = tempfile.mkdtemp(prefix="acre-bundle-")
    root = os.path.join(stage, "acre")

    def put(src: str, rel: str) -> None:
        dst = os.path.join(root, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)

    for name in ("windows_rung1.parquet", "windows_rung1_features.json", "graph_firstplan.npz"):
        put(os.path.join(DATA, name), f"data/processed/gotham/{name}")
    info = compact_flows(os.path.join(root, "data", "processed", "gotham", "flowviews_causal"))
    for f in glob.glob(os.path.join(VIEWS, "fold[0-3]_seed[0-9]*.npz")):
        if os.path.basename(f)[:-4].split("_seed")[1].isdigit():          # merged outputs only
            put(f, f"artifacts/models/gotham_views_firstplan/{os.path.basename(f)}")
    for suffix in ("_a_lgbm.txt", "_b_transformer.weights.h5", "_c_gnn.weights.h5"):
        put(os.path.join(VIEWS, "fold0_seed42" + suffix), f"artifacts/models/gotham_views_firstplan/fold0_seed42{suffix}")
    for f in glob.glob(os.path.join(DEMO, "case*")):
        put(f, f"artifacts/demo/{os.path.basename(f)}")
    put(os.path.join(REAL, "attack_outcomes.csv"), "artifacts/adversarial_gotham_real/attack_outcomes.csv")
    for f in range(4):
        name = f"fold{f}_pad0_slow1_split0_alerts.parquet"
        put(os.path.join(REAL, name), f"artifacts/adversarial_gotham_real/{name}")
    manifest = {"flows": info, "files": sorted(os.path.relpath(os.path.join(dp, fn), stage).replace(os.sep, "/")
                                                for dp, _, fns in os.walk(stage) for fn in fns)}
    json.dump(manifest, open(os.path.join(root, "demo-bundle.json"), "w"), indent=1)
    with tarfile.open(args.out, "w:gz") as tar:
        tar.add(root, arcname="acre")
    shutil.rmtree(stage)
    print(json.dumps(info), f"{len(manifest['files'])} files", f"{os.path.getsize(args.out) / 1e6:.1f} MB -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
