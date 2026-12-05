"""Checks 1 and 2 of docs/gotham-implementation-plan.md section 3.5.

Check 3 (join integrity) is scripts/12_verify_gotham_extract.py. Check 4 (the leakage
probe) needs a split and runs inside scripts/21_gotham_prepare_windows.py.

  1. ROUND TRIP. The released CSVs are per packet, so the comparison has three parts:
     a. packet count, CSV rows against IP packets read from the PCAPs, all 78 devices;
     b. byte total, CSV frame.len against the extractor's ip.len plus the 14-byte
        Ethernet header, on the round-trip devices;
     c. flow count, flows rebuilt from the CSV by an independent implementation
        (pandas, no shared code with the extractor) against the extractor's count.
  2. LABEL SANITY. Packets per raw label per scenario, and the benign share of each
     capture. The release's metadata JSONs are missing, so the reference is the label
     list in the release's own README.

Usage, from acre/:
    ..\\.venv\\Scripts\\python.exe scripts\\20_gotham_precheck.py --root <unzipped-root>
"""
from __future__ import annotations

import argparse
import glob
import os
import sys

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "data", "processed", "gotham")
IDLE_S = 120.0


def csv_packets(root: str, device: str) -> pd.DataFrame:
    cols = ["frame.time", "frame.len", "ip.src", "ip.dst", "ip.proto",
            "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "label"]
    c = pd.read_csv(os.path.join(root, "processed", device + ".csv"), usecols=cols,
                    low_memory=False)
    t = c["frame.time"].str.replace(" GMT", "", regex=False)
    whole = pd.to_datetime(t.str.slice(0, 21), format="%b %d, %Y %H:%M:%S")
    frac = t.str.slice(22, 28).astype("int64")          # microseconds
    c["us"] = whole.astype("int64") // 1000 + frac
    c["sport"] = c["tcp.srcport"].fillna(c["udp.srcport"]).fillna(0).astype("int64")
    c["dport"] = c["tcp.dstport"].fillna(c["udp.dstport"]).fillna(0).astype("int64")
    c["proto"] = pd.to_numeric(c["ip.proto"].astype(str).str.split(",").str[0],
                               errors="coerce").fillna(-1).astype("int64")
    # An ICMP error quotes the packet that caused it, and Tshark reports the quoted
    # port as if it were the ICMP packet's own. The packet has no port, so the CSV
    # would otherwise split one ICMP conversation into a flow per quoted port.
    icmp = c["proto"] == 1
    c.loc[icmp, ["sport", "dport"]] = 0
    return c


def rebuild_flows(c: pd.DataFrame, spans: dict) -> pd.DataFrame:
    """Flow counts per scenario from the CSV alone, two definitions.

    'per capture' is one flow per canonical five-tuple per capture, with no timeout.
    'strict' also splits a five-tuple wherever two packets are more than 120 s apart.
    """
    a = c["ip.src"].astype(str) + ":" + c["sport"].astype(str)
    b = c["ip.dst"].astype(str) + ":" + c["dport"].astype(str)
    lo, hi = np.where(a <= b, a, b), np.where(a <= b, b, a)
    key = pd.Series(lo, index=c.index) + "|" + pd.Series(hi, index=c.index) \
        + "|" + c["proto"].astype(str)
    rows = []
    for scenario, (t0, t1) in spans.items():
        m = (c["us"] >= t0) & (c["us"] <= t1)
        k, us = key[m], c.loc[m, "us"]
        order = np.lexsort((us.to_numpy(), k.to_numpy()))
        ks, ts = k.to_numpy()[order], us.to_numpy()[order]
        new_key = np.r_[True, ks[1:] != ks[:-1]]
        gap = np.r_[0, np.diff(ts)] / 1e6
        rows.append({"scenario": scenario, "csv_packets": int(m.sum()),
                     "flows_per_capture": int(new_key.sum()),
                     "flows_strict_120s": int((new_key | (gap > IDLE_S)).sum())})
    return pd.DataFrame(rows)


def round_trip(root: str, device: str, summary: pd.DataFrame) -> None:
    print(f"\n--- round trip: {device} ---")
    f = pd.read_parquet(os.path.join(OUT, "flows", device + ".parquet"),
                        columns=["scenario", "meta_t_start_us", "duration_s",
                                 "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd"])
    c = csv_packets(root, device)
    row = summary[summary.device == device].iloc[0]
    n_ip = int(row.packets - row.non_ip)
    pk = int((f.pkts_fwd + f.pkts_bwd).sum())
    by = int((f.bytes_fwd + f.bytes_bwd).sum())
    print(f"  packets: CSV {len(c):,}   PCAP IP {n_ip:,}   in flows {pk:,}   "
          f"difference CSV-PCAP {len(c) - n_ip:+,}")
    eth = by + 14 * pk
    print(f"  bytes:   CSV frame.len {int(c['frame.len'].sum()):,}   "
          f"extractor ip.len + 14/pkt {eth:,}   "
          f"ratio {c['frame.len'].sum() / eth:.6f}")
    f["end"] = f.meta_t_start_us + (f.duration_s * 1e6).round().astype("int64")
    spans = {s: (int(g.meta_t_start_us.min()), int(g.end.max()))
             for s, g in f.groupby("scenario")}
    r = rebuild_flows(c, spans)
    r["extractor_flows"] = r.scenario.map(f.groupby("scenario").size())
    # packets the PCAP holds and the CSV does not can only add flows on the extractor side
    f["pk"] = f.pkts_fwd + f.pkts_bwd
    r["pcap_minus_csv_pkts"] = r.scenario.map(f.groupby("scenario").pk.sum()) - r.csv_packets
    r["extractor_minus_csv_flows"] = r.extractor_flows - r.flows_per_capture
    print(r.to_string(index=False))
    # The extractor applies its 120 s idle timeout lazily, at a scan every 500,000
    # packets, so its count has to fall between 'never split' and 'always split',
    # after allowing one extra flow per packet the CSV lacks.
    ok = ((r.extractor_flows >= r.flows_per_capture)
          & (r.extractor_flows <= r.flows_strict_120s + r.pcap_minus_csv_pkts)).all()
    print("  flow count: " + ("PASS, between one flow per five-tuple per capture and the "
          "strict 120 s split, allowing one flow per packet the CSV lacks"
          if ok else "DISAGREES, see above"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--devices", nargs="*",
                    default=["iotsim-air-quality-1", "iotsim-city-power-1"])
    args = ap.parse_args()
    summary = pd.read_csv(os.path.join(OUT, "extract_summary.csv"))
    summary["ip"] = summary.packets - summary.non_ip
    summary["diff"] = summary.csv_rows - summary.ip

    print("=== CHECK 1a. packet count, CSV rows against PCAP IP packets, 78 devices ===")
    exact = int((summary["diff"] == 0).sum())
    short = summary[(summary["diff"] < 0)]
    long_ = summary[(summary["diff"] > 0)]
    print(f"  exact match {exact}   CSV short of PCAP {len(short)} "
          f"(by {int(-short['diff'].sum()):,} packets, max {int(-short['diff'].min()):,})   "
          f"CSV longer than PCAP {len(long_)}")
    ip = dict(zip(summary.device, summary.ip))
    for _, r in long_.sort_values("diff", ascending=False).iterrows():
        sibs = [d for d in ip if d != r.device and d.startswith(r.device)]
        with_sibs = r.ip + sum(ip[d] for d in sibs)
        print(f"  {r.device:<34} CSV {r.csv_rows:>10,}  PCAP {r.ip:>10,}  "
              f"extra {r['diff']:>8,}   own + {len(sibs)} prefix sibling(s) "
              f"= {with_sibs:,}  ({'EXPLAINS IT' if abs(with_sibs - r.csv_rows) <= 0.005 * r.csv_rows else 'does not explain it'})")

    print("\n=== CHECK 1b/1c. bytes and flow count on the round-trip devices ===")
    for d in args.devices:
        round_trip(args.root, d, summary)

    print("\n=== CHECK 2. label sanity: packets per raw label per scenario ===")
    fr = [pd.read_parquet(p, columns=["scenario", "label_raw", "label", "pkts_fwd", "pkts_bwd"])
          for p in sorted(glob.glob(os.path.join(OUT, "flows", "*.parquet")))]
    F = pd.concat(fr, ignore_index=True)
    F["pkts"] = F.pkts_fwd + F.pkts_bwd
    F.loc[F.label_raw == "", "label_raw"] = "(no CSV row)"
    t = F.groupby(["scenario", "label_raw", "label"]).agg(flows=("pkts", "size"),
                                                         packets=("pkts", "sum"))
    print(t.to_string())
    print("\n  benign share of packets per scenario:")
    tot = F.groupby("scenario").pkts.sum()
    ben = F[F.label == "Benign"].groupby("scenario").pkts.sum()
    for s in tot.index:
        print(f"    {s:<20} {100 * ben.get(s, 0) / tot[s]:6.2f}%  of {tot[s]:>12,} packets")
    print(f"\n  distinct raw labels: {F.label_raw.nunique()} "
          f"(18 in the label map, plus the no-CSV-row marker if present)")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
