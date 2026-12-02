"""Build the window-level table for ladder rungs 1 and 2, and run check 4 on it.

One row per (device capture, source host, 60 s window), which is the unit the label
exclusions were decided at and the unit the fusion rule decides on. Rungs 1 and 2 give
every model ONE SHARED VECTOR, so this script flattens what the three views will later
see separately into a single row:

  C block  the host-window features as extracted (ipt_n is dropped: it equals
           pkts_out - 1 in every window)
  A block  flow statistics, averaged over the flows this host STARTED in this window,
           plus the protocol mix of those flows
  B block  the first 8 tokens of those flows' packet sequences, averaged per position
           (direction and size bin), plus the share of flows long enough to have one

A and B exist only where the host opened a flow in the window, which is about a
quarter of windows; three indicator columns say which blocks are absent, since a
network cannot take NaN the way a tree can.

The split is by DEVICE: four folds, each holding out 2 of the 8 devices that carry
attacks plus a quarter of the 70 benign-only devices, arranged so every fold tests all
five attack classes. Within the training devices the last 20% of each capture, by
time, is the validation slice. mirai-infection is never held out as a scenario
(plan section 4.1).

Check 4 of plan section 3.5 then runs on that split and nothing is trained here:
  a. duplicate rows at float32, overall and per class, and conflicting labels
  b. what one feature alone can do, device-held-out
  c. test rows identical to a training row, per fold
  d. source hosts shared between train and test captures

Writes data/processed/gotham/windows_rung1.parquet and
artifacts/reports/gotham_leakage_probe.{json,md}.
"""
from __future__ import annotations

import glob
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import balanced_accuracy_score
from sklearn.tree import DecisionTreeClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from acre.extract.gotham import TRAIN_EXCLUDED  # noqa: E402

OUT = os.path.join(ROOT, "data", "processed", "gotham")
REPORTS = os.path.join(ROOT, "artifacts", "reports")

C_FEATS = ["pkts_out", "bytes_out", "syn_out", "flows_started", "n_dsts", "n_dports",
           "syn_share", "gap_mean_s", "gap_cv", "ipt_mean_s", "ipt_cv"]
FLOW_FEATS = ["duration_s", "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd", "len_min",
              "len_max", "len_mean", "len_std", "iat_mean", "iat_std", "iat_min",
              "iat_max", "syn", "ack", "fin", "rst", "psh", "urg", "bytes_per_s",
              "pkts_per_s"]
PROTOS = {"tcp": 6, "udp": 17, "icmp": 1, "gre": 47}
SEQ_POS = 8

# Each test fold: two attack-bearing devices, chosen so C2, DDoS, Recon, BruteForce and
# ToolTransfer are all present in every fold's test set and in every fold's train set.
ATTACK_FOLDS = {
    "iotsim-combined-cycle-1": 0, "iotsim-air-quality-1": 0,
    "iotsim-building-monitor-1": 1, "iotsim-city-power-1": 1,
    "iotsim-ip-camera-museum-1": 2, "iotsim-combined-cycle-10": 2,
    "iotsim-domotic-monitor-1": 3, "iotsim-ip-camera-street-1": 3,
}
N_FOLDS = 4
VAL_SHARE = 0.20


def flow_blocks(device: str) -> pd.DataFrame:
    """A and B blocks for one device, keyed on (meta_host, window)."""
    f = pd.read_parquet(os.path.join(OUT, "flows", device + ".parquet"),
                        columns=["flow_id", "meta_src", "window", "proto"] + FLOW_FEATS)
    keys = ["meta_src", "window"]
    a = f.groupby(keys)[FLOW_FEATS].mean().add_prefix("fa_").add_suffix("_mean")
    n = f.groupby(keys).size().rename("n_flows")
    for name, code in PROTOS.items():
        a[f"fa_share_{name}"] = (f["proto"] == code).groupby([f[k] for k in keys]).mean()

    with np.load(os.path.join(OUT, "seqs", device + ".npz")) as z:
        ids, tok = z["flow_id"], z["tokens"][:, :SEQ_POS, :2].astype("float32")
    s = pd.DataFrame(tok.reshape(len(ids), -1),
                     columns=[f"fb_{w}_{k}" for k in range(SEQ_POS) for w in ("dir", "size")])
    s["flow_id"] = ids
    s = s.merge(f[["flow_id"] + keys], on="flow_id", how="inner")
    b = s.groupby(keys).mean(numeric_only=True).drop(columns="flow_id")
    b["n_seq"] = s.groupby(keys).size()

    out = a.join(n).join(b).reset_index().rename(columns={"meta_src": "meta_host"})
    out["fb_seq_share"] = (out["n_seq"].fillna(0) / out["n_flows"]).astype("float32")
    return out.drop(columns=["n_seq", "n_flows"])


def build() -> tuple[pd.DataFrame, list[str]]:
    rows = []
    for path in sorted(glob.glob(os.path.join(OUT, "hosts", "*.parquet"))):
        device = os.path.basename(path)[:-8]
        h = pd.read_parquet(path)
        h = h[~h["label"].isin(TRAIN_EXCLUDED)]
        if h.empty:
            continue
        h = h[["device", "scenario", "meta_host", "window", "label", "label_tier",
               "attack_share"] + C_FEATS]
        h = h.merge(flow_blocks(device), on=["meta_host", "window"], how="left")
        rows.append(h)
    W = pd.concat(rows, ignore_index=True)

    a_cols = [c for c in W.columns if c.startswith("fa_")]
    b_cols = [c for c in W.columns if c.startswith("fb_")]
    W["gap_absent"] = W["gap_cv"].isna().astype("float32")
    W["ipt_absent"] = W["ipt_cv"].isna().astype("float32")
    W["flow_absent"] = W[a_cols[0]].isna().astype("float32")
    feats = C_FEATS + a_cols + b_cols + ["gap_absent", "ipt_absent", "flow_absent"]
    W[feats] = W[feats].astype("float32")
    W["y"] = (W["label"] != "Benign").astype("int8")

    # folds: the 8 attack devices by hand, the 70 benign-only ones dealt round the
    # families so each fold gets a spread of device types
    benign_only = sorted(d for d in W["device"].unique() if d not in ATTACK_FOLDS)
    fold = dict(ATTACK_FOLDS)
    fold.update({d: i % N_FOLDS for i, d in enumerate(benign_only)})
    W["fold"] = W["device"].map(fold).astype("int8")

    # the last 20% of each capture, by time, is the validation slice when the
    # device is on the training side
    W["late"] = False
    for _, g in W.groupby(["device", "scenario"]):
        cut = np.quantile(g["window"].to_numpy(), 1 - VAL_SHARE)
        W.loc[g.index[g["window"] > cut], "late"] = True
    return W, feats


def hashes(X: np.ndarray) -> np.ndarray:
    return pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()


def probe(W: pd.DataFrame, feats: list[str]) -> dict:
    X = W[feats].fillna(-1.0).to_numpy("float32")
    y, fold, lab = W["y"].to_numpy(), W["fold"].to_numpy(), W["label"].to_numpy()
    h = hashes(X)
    res: dict = {"rows": int(len(W)), "features": len(feats)}

    # a. duplicates
    first = ~pd.Series(h).duplicated().to_numpy()
    per = {}
    for name in sorted(set(lab)):
        m = lab == name
        per[name] = {"rows": int(m.sum()),
                     "distinct": int(len(np.unique(h[m]))),
                     "duplicate_%": round(100 * (1 - len(np.unique(h[m])) / m.sum()), 2)}
    ylab = pd.Series(y).groupby(h).agg(["min", "max"])
    conflict = set(ylab.index[ylab["min"] != ylab["max"]])
    res["duplicates"] = {
        "duplicate_rows": int((~first).sum()),
        "duplicate_%": round(100 * (~first).mean(), 2),
        "distinct_vectors": int(first.sum()),
        "vectors_with_both_labels": len(conflict),
        "rows_on_conflicting_vectors": int(np.isin(h, list(conflict)).sum()),
        "per_class": per,
    }

    # b. one feature alone, device-held-out
    single = []
    for j, name in enumerate(feats):
        accs = []
        for k in range(N_FOLDS):
            tr, te = fold != k, fold == k
            t = DecisionTreeClassifier(max_depth=3, class_weight="balanced", random_state=0)
            t.fit(X[tr, j:j + 1], y[tr])
            accs.append(balanced_accuracy_score(y[te], t.predict(X[te, j:j + 1])))
        single.append({"feature": name, "mean": float(np.mean(accs)),
                       "worst_fold": float(min(accs)), "best_fold": float(max(accs))})
    single.sort(key=lambda r: -r["mean"])
    res["single_feature"] = single
    res["single_feature_flagged"] = [r["feature"] for r in single if r["worst_fold"] >= 0.99]

    # c. train/test overlap, and d. shared source hosts, per fold
    res["folds"] = []
    host = W["meta_host"].to_numpy()
    for k in range(N_FOLDS):
        tr, te = fold != k, fold == k
        seen = pd.Series(1 << y[tr].astype(np.int64)).groupby(h[tr]).agg(np.bitwise_or.reduce)
        hit = pd.Series(h[te]).map(seen).fillna(0).astype(np.int64).to_numpy()
        same = ((hit >> y[te].astype(np.int64)) & 1).astype(bool)
        att = te & (y == 1)
        train_attack_hosts = set(host[tr & (y == 1)])
        shared = np.isin(host[att], list(train_attack_hosts))
        cls = {}
        for name in sorted(set(lab[te])):
            m = lab[te] == name
            cls[name] = {"test_rows": int(m.sum()),
                         "identical_to_train_%": round(100 * (hit[m] > 0).mean(), 1)}
        res["folds"].append({
            "fold": k, "test_devices_with_attacks": sorted(
                d for d, f in ATTACK_FOLDS.items() if f == k),
            "train_rows": int(tr.sum()), "test_rows": int(te.sum()),
            "test_attack_rows": int(att.sum()),
            "test_identical_to_train": int((hit > 0).sum()),
            "test_identical_to_train_%": round(100 * (hit > 0).mean(), 2),
            "of_which_same_label": int(same.sum()),
            "of_which_other_label_only": int(((hit > 0) & ~same).sum()),
            "attack_rows_from_a_host_also_attacking_in_train_%":
                round(100 * shared.mean(), 1) if att.any() else None,
            "per_class": cls,
        })
    return res


def main() -> int:
    W, feats = build()
    W.attrs = {}
    W.to_parquet(os.path.join(OUT, "windows_rung1.parquet"), index=False)
    with open(os.path.join(OUT, "windows_rung1_features.json"), "w", encoding="utf-8") as fh:
        json.dump(feats, fh, indent=1)

    print(f"{len(W):,} windows, {len(feats)} features "
          f"({len(C_FEATS)} C, {sum(c.startswith('fa_') for c in feats)} A, "
          f"{sum(c.startswith('fb_') for c in feats)} B, 3 absence indicators)")
    print(f"A and B blocks present in {100 * (1 - W.flow_absent.mean()):.1f}% of windows")
    print("\nclass by fold (test side):")
    print(pd.crosstab(W["label"], W["fold"]).to_string())
    print("\ntrain / val / test rows per fold:")
    for k in range(N_FOLDS):
        tr = W[(W.fold != k) & ~W.late]
        va = W[(W.fold != k) & W.late]
        te = W[W.fold == k]
        print(f"  fold {k}: train {len(tr):>6,} ({int(tr.y.sum()):>5,} attack)   "
              f"val {len(va):>5,} ({int(va.y.sum()):>4,} attack)   "
              f"test {len(te):>6,} ({int(te.y.sum()):>5,} attack)")
        missing = set(W.label.unique()) - set(va.label.unique())
        if missing:
            print(f"          validation slice lacks: {sorted(missing)}")

    res = probe(W, feats)
    os.makedirs(REPORTS, exist_ok=True)
    with open(os.path.join(REPORTS, "gotham_leakage_probe.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1)

    d = res["duplicates"]
    md = ["# Gotham window table: leakage probe (plan section 3.5, check 4)", "",
          f"{res['rows']:,} windows, {res['features']} features, device-held-out, 4 folds.", "",
          "## a. Duplicates at float32", "",
          f"{d['duplicate_rows']:,} rows ({d['duplicate_%']}%) repeat an earlier row exactly; "
          f"{d['distinct_vectors']:,} distinct vectors. {d['vectors_with_both_labels']} "
          f"vectors occur under both labels, covering {d['rows_on_conflicting_vectors']:,} rows.",
          "", pd.DataFrame.from_dict(d["per_class"], orient="index").rename_axis("class")
          .reset_index().to_markdown(index=False), "",
          "## b. One feature alone (depth-3 tree, balanced accuracy on the held-out devices)", "",
          f"Flagged, worst fold at or above 99%: "
          f"{', '.join(res['single_feature_flagged']) or 'none'}.", "",
          pd.DataFrame(res["single_feature"]).head(15).round(4).to_markdown(index=False), "",
          "## c and d. Overlap between train and test, per fold", ""]
    ft = pd.DataFrame([{k: v for k, v in f.items() if k not in ("per_class",)}
                       for f in res["folds"]])
    md += [ft.to_markdown(index=False), ""]
    for f in res["folds"]:
        md += [f"Fold {f['fold']}, share of test rows identical to a training row, by class: "
               + ", ".join(f"{c} {v['identical_to_train_%']}%" for c, v in f["per_class"].items()),
               ""]
    with open(os.path.join(REPORTS, "gotham_leakage_probe.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md))
    print("\n" + "\n".join(md))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
