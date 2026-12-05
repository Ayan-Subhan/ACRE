"""Packet tables for the realizable attacks, and the check that they reproduce the views.

    python scripts/32_gotham_packets.py --stage cache --zip E:/gotham/GothamDataset2025.zip
    python scripts/32_gotham_packets.py --stage gate

A realizable attack changes the attacker's packets and re-runs the extractor
(scripts/33). Parsing a PCAP and looking up each packet's label is most of the
extractor's cost, so this script does it once for the 8 devices that carry attacks:
every frame of every capture becomes one row of a packet table
(``acre.extract.gotham.PACKET_FIELDS``), read straight from the dataset zip.

--stage cache   E:/gotham/packets/<device>/<k>.npz per capture, and meta.json with the
                capture list and the label names.
--stage parts   One extractor per capture, pickled to E:/gotham/parts/<device>/<k>.pkl, so a
                realizable attack on one scenario re-extracts only that capture and
                merges it with the clean others (``merge_parts``). Gate 3: the merged
                parts reproduce the stored views exactly, as gate 1 does.
--stage gate    Gate 1: driving the extractor from the tables (``consume_packets``)
                reproduces the stored flows, hosts, seqs and snaps of each device exactly.
                Gate 2: the device's windows rebuilt from them equal its rows of
                windows_rung1.parquet. Also checks that the attackers' addresses send no
                attack packet in any of the 70 benign-only devices, which is why only 8
                devices need tables.
"""
from __future__ import annotations

import argparse
import json
import os
import pickle
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from acre.extract.gotham import (TRAIN_EXCLUDED, DatasetZip, DeviceExtractor,  # noqa: E402
                                LabelIndex, parse_capture, write_views)

ROOT = os.path.join(HERE, "..")
OUT = os.path.join(ROOT, "data", "processed", "gotham")
ZIP = "E:/gotham/GothamDataset2025.zip"
CACHE = "E:/gotham/packets"
GATE = "E:/gotham/gate"
PARTS = "E:/gotham/parts"
FLOW_UID = 31                   # position of uid in an extractor flow row
C_FEATS = ["pkts_out", "bytes_out", "syn_out", "flows_started", "n_dsts", "n_dports",
           "syn_share", "gap_mean_s", "gap_cv", "ipt_mean_s", "ipt_cv"]
ATTACK_DEVICES = ("iotsim-combined-cycle-1", "iotsim-air-quality-1", "iotsim-building-monitor-1",
                  "iotsim-city-power-1", "iotsim-ip-camera-museum-1", "iotsim-combined-cycle-10",
                  "iotsim-domotic-monitor-1", "iotsim-ip-camera-street-1")


# ------------------------------------------------------------------ tables on disk
def names_only(names: list[str]) -> LabelIndex:
    """A LabelIndex with the names and no rows: what the extractor needs when the labels
    come from the packet table."""
    return LabelIndex(np.empty(0, "int64"), np.empty(0, "uint64"), np.empty(0, "int16"), list(names))


def load_device(device: str, cache: str = CACHE):
    """(meta, [packet table per capture]) of one device."""
    d = os.path.join(cache, device)
    meta = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8"))
    tables = []
    for c in meta["captures"]:
        with np.load(os.path.join(d, c["file"])) as z:
            tables.append({k: z[k] for k in z.files})
    return meta, tables


def extract_tables(device: str, names: list[str], scenarios: list[str], tables: list[dict],
                   out_dir: str) -> dict:
    """Run the extractor over packet tables and write the device's four view files."""
    ex = DeviceExtractor(device, names_only(names))
    for scenario, tab in zip(scenarios, tables):
        ex.consume_packets(tab, scenario)
    return write_views(ex, device, out_dir)


def extract_parts(device: str, names: list[str], scenarios: list[str], tables: list[dict]) -> list:
    """One extractor per capture. Captures never share a flow (each ends with every open
    flow expired); ``merge_parts`` puts them back together."""
    parts = []
    for scenario, tab in zip(scenarios, tables):
        ex = DeviceExtractor(device, names_only(names))
        ex.consume_packets(tab, scenario)
        parts.append(ex)
    return parts


def merge_parts(device: str, names: list[str], parts: list) -> DeviceExtractor:
    """The extractor one sequential run over the parts' captures would leave: flow ids and
    uids renumbered in capture order, host windows joined. Exact as long as no (host,
    window) appears in two captures, which is asserted."""
    ex = DeviceExtractor(device, names_only(names))
    nf = nu = 0
    for p in parts:
        for r in p.flow_rows:
            r = list(r)
            r[0] += nf
            r[FLOW_UID] += nu
            ex.flow_rows.append(tuple(r))
        ex.seq_ids += [i + nf for i in p.seq_ids]
        ex.seq_data += p.seq_data
        ex.seq_win += p.seq_win
        ex.snap_rows += [(r[0] + nu, *r[1:]) for r in p.snap_rows]
        both = ex.hosts.keys() & p.hosts.keys()
        if both:
            raise ValueError(f"{device}: {len(both)} host windows span two captures, e.g. {next(iter(both))}")
        ex.hosts.update(p.hosts)
        for k, v in p.counts.items():
            ex.counts[k] += v
        nf += len(p.flow_rows)
        nu += p._uid
    ex._uid = nu
    return ex


def parts_path(device: str, k: int, parts_dir: str = PARTS) -> str:
    return os.path.join(parts_dir, device, f"{k:02d}.pkl")


class _Unpickler(pickle.Unpickler):
    """Parts pickled before the Gotham code moved out of ../aad (Dec 2, 2026) name the package
    ``aad``; it is now ``acre``."""

    def find_class(self, module, name):
        if module == "aad" or module.startswith("aad."):
            module = "acre" + module[3:]
        return super().find_class(module, name)


def load_parts(device: str, parts_dir: str = PARTS) -> list:
    meta = json.load(open(os.path.join(CACHE, device, "meta.json"), encoding="utf-8"))
    out = []
    for k in range(len(meta["captures"])):
        with open(parts_path(device, k, parts_dir), "rb") as fh:
            out.append(_Unpickler(fh).load())
    return out


def parts_device(device: str, cache: str, parts_dir: str, gate_dir: str) -> tuple[str, list[str]]:
    t0 = time.time()
    meta, tables = load_device(device, cache)
    parts = extract_parts(device, meta["names"], [c["scenario"] for c in meta["captures"]], tables)
    os.makedirs(os.path.join(parts_dir, device), exist_ok=True)
    for k, p in enumerate(parts):
        with open(parts_path(device, k, parts_dir), "wb") as fh:
            pickle.dump(p, fh, protocol=pickle.HIGHEST_PROTOCOL)
    stats = write_views(merge_parts(device, meta["names"], parts), device, gate_dir)
    return f"{device}: {stats['packets']:,} frames, {time.time() - t0:.0f}s", compare_views(device, gate_dir, stats)


# ------------------------------------------------------------------ stage cache
def cache_device(zip_path: str, device: str, cache: str) -> str:
    t0 = time.time()
    ds = DatasetZip(zip_path)
    labels = ds.load_labels(device)
    caps = ds.list_devices()[device]
    d = os.path.join(cache, device)
    os.makedirs(d, exist_ok=True)
    meta = {"device": device, "names": labels.names if labels else [], "captures": []}
    total = 0
    for k, (scenario, member) in enumerate(caps):
        with ds.open(member) as handle:
            tab = parse_capture(handle, labels)
        name = f"{k:02d}.npz"
        np.savez(os.path.join(d, name), **tab)
        meta["captures"].append({"scenario": scenario, "member": member, "file": name,
                                 "frames": int(len(tab["us"]))})
        total += len(tab["us"])
    json.dump(meta, open(os.path.join(d, "meta.json"), "w", encoding="utf-8"), indent=1)
    return f"{device}: {len(caps)} captures, {total:,} frames, {time.time() - t0:.0f}s"


# ------------------------------------------------------------------ stage gate
def host_windows(hosts: pd.DataFrame) -> pd.DataFrame:
    """The window rows scripts/21 keeps from a hosts frame: not excluded, C block, flags."""
    h = hosts[~hosts["label"].isin(TRAIN_EXCLUDED)].copy()
    h["gap_absent"] = h["gap_cv"].isna().astype("float32")
    h["ipt_absent"] = h["ipt_cv"].isna().astype("float32")
    h[C_FEATS] = h[C_FEATS].astype("float32")
    h["y"] = (h["label"] != "Benign").astype("int8")
    return h[["device", "scenario", "meta_host", "window", "label", "y"] + C_FEATS
             + ["gap_absent", "ipt_absent"]].reset_index(drop=True)


def gate_device(device: str, cache: str, gate_dir: str) -> tuple[str, list[str]]:
    t0 = time.time()
    meta, tables = load_device(device, cache)
    stats = extract_tables(device, meta["names"], [c["scenario"] for c in meta["captures"]],
                           tables, gate_dir)
    return f"{device}: {stats['packets']:,} frames, {time.time() - t0:.0f}s", compare_views(device, gate_dir, stats)


def compare_views(device: str, gate_dir: str, stats: dict) -> list[str]:
    """Differences between the stored views of a device and those written to gate_dir."""
    bad = []
    for sub in ("flows", "hosts", "snaps"):
        a = pd.read_parquet(os.path.join(OUT, sub, device + ".parquet"))
        b = pd.read_parquet(os.path.join(gate_dir, sub, device + ".parquet"))
        try:
            pd.testing.assert_frame_equal(a, b, check_exact=True)
        except AssertionError as exc:
            bad.append(f"{sub}: {str(exc)[:300]}")
    with np.load(os.path.join(OUT, "seqs", device + ".npz")) as za, \
            np.load(os.path.join(gate_dir, "seqs", device + ".npz")) as zb:
        for k in za.files:
            if not np.array_equal(za[k], zb[k]):
                bad.append(f"seqs: {k} differs")
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"))
    w0 = W[W.device == device][["device", "scenario", "meta_host", "window", "label", "y"] + C_FEATS
                               + ["gap_absent", "ipt_absent"]].reset_index(drop=True)
    w1 = host_windows(pd.read_parquet(os.path.join(gate_dir, "hosts", device + ".parquet")))
    try:
        pd.testing.assert_frame_equal(w0, w1, check_exact=True, check_dtype=False)
    except AssertionError as exc:
        bad.append(f"windows: {str(exc)[:300]}")
    s = pd.read_csv(os.path.join(OUT, "extract_summary.csv")).set_index("device").loc[device]
    for k in ("packets", "non_ip", "flows", "seqs", "snapshots", "host_windows"):
        if int(s[k]) != int(stats[k]):
            bad.append(f"summary {k}: {s[k]} stored, {stats[k]} from tables")
    return bad


def attackers_elsewhere() -> str:
    """Attack hosts seen sending attack-labelled packets outside the 8 devices."""
    W = pd.read_parquet(os.path.join(OUT, "windows_rung1.parquet"), columns=["device", "meta_host", "label"])
    hosts = set(W.loc[W.label != "Benign", "meta_host"])
    found = []
    for dev in sorted(W.device.unique()):
        if dev in ATTACK_DEVICES:
            continue
        h = pd.read_parquet(os.path.join(OUT, "hosts", dev + ".parquet"), columns=["meta_host", "attack_pkts"])
        n = int(h.loc[h.meta_host.isin(hosts), "attack_pkts"].sum())
        if n:
            found.append(f"{dev}: {n}")
    return "none" if not found else ", ".join(found)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", choices=("cache", "gate", "parts"), required=True)
    ap.add_argument("--parts-dir", default=PARTS)
    ap.add_argument("--zip", default=ZIP)
    ap.add_argument("--cache", default=CACHE)
    ap.add_argument("--gate-dir", default=GATE)
    ap.add_argument("--devices", nargs="*", default=list(ATTACK_DEVICES))
    ap.add_argument("--workers", type=int, default=3)
    args = ap.parse_args()

    if args.stage == "cache":
        with ProcessPoolExecutor(args.workers) as pool:
            futs = {pool.submit(cache_device, args.zip, d, args.cache): d for d in args.devices}
            for f in as_completed(futs):
                print(f.result(), flush=True)
        return 0

    if args.stage == "gate":
        print(f"attack packets from attacker addresses in benign-only devices: {attackers_elsewhere()}")
    failed = 0
    with ProcessPoolExecutor(args.workers) as pool:
        futs = {(pool.submit(gate_device, d, args.cache, args.gate_dir) if args.stage == "gate" else
                 pool.submit(parts_device, d, args.cache, args.parts_dir, args.gate_dir)): d for d in args.devices}
        for f in as_completed(futs):
            line, bad = f.result()
            print(line, "reproduces flows, hosts, seqs, snaps and windows exactly" if not bad
                  else "MISMATCH", flush=True)
            for b in bad:
                print("   ", b, flush=True)
            failed += bool(bad)
    gates = "gates 1 and 2" if args.stage == "gate" else "gate 3 (merged parts)"
    print(f"{gates} pass on every device" if not failed else f"{failed} device(s) fail the gate")
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
