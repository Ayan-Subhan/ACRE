"""Extract the three views from the Gotham Dataset 2025.

One worker per device, because the device's label CSV is loaded once and reused across
all of that device's captures. Devices are started largest first, so the long captures
are not left to run alone at the end.

Usage, from acre/ with the repository venv:
    ..\\.venv\\Scripts\\python.exe scripts\\11_extract_gotham.py --root <unzipped-root> \\
        --out data\\processed\\gotham [--devices iotsim-city-power-1 ...] [--workers 5]

Writes flows/<device>.parquet, seqs/<device>.npz, hosts/<device>.parquet under --out,
plus extract_summary.csv with per-device counts and label coverage.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import pandas as pd  # noqa: E402

from acre.extract.gotham import extract_device, list_devices  # noqa: E402


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", required=True,
                        help="unzipped dataset root (the folder holding raw/ and processed/)")
    parser.add_argument("--out", default=os.path.join("data", "processed", "gotham"))
    parser.add_argument("--devices", nargs="*", default=None,
                        help="limit to these devices; default is all")
    parser.add_argument("--workers", type=int, default=5,
                        help="parallel devices; keep below the core count, the big "
                             "captures hold large flow tables")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not os.path.isdir(os.path.join(args.root, "raw")):
        print(f"no raw/ under {args.root}", file=sys.stderr)
        return 2

    devices = list_devices(args.root)
    if args.devices:
        missing = [d for d in args.devices if d not in devices]
        if missing:
            print(f"unknown device(s): {', '.join(missing)}", file=sys.stderr)
            return 2
        devices = {d: devices[d] for d in args.devices}

    # largest first: total capture bytes per device
    weight = {d: sum(os.path.getsize(p) for _, p in caps) for d, caps in devices.items()}
    order = sorted(devices, key=lambda d: -weight[d])
    total_bytes = sum(weight.values())
    print(f"{len(order)} device(s), {len(sum(devices.values(), []))} capture(s), "
          f"{total_bytes/1e9:.1f} GB, {args.workers} worker(s)")
    os.makedirs(args.out, exist_ok=True)

    started = time.perf_counter()
    results, failures = [], []
    done_bytes = 0

    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(extract_device, args.root, d, devices[d], args.out): d
                   for d in order}
        for future in as_completed(futures):
            device = futures[future]
            done_bytes += weight[device]
            try:
                stats = future.result()
            except Exception as exc:                      # keep going, report at the end
                failures.append((device, f"{type(exc).__name__}: {exc}"))
                print(f"  FAILED {device}: {type(exc).__name__}: {exc}", flush=True)
                continue
            results.append(stats)
            print(f"  [{done_bytes/total_bytes*100:5.1f}%] {device:<42} "
                  f"{stats['packets']:>10,} pkt  {stats['flows']:>9,} flows  "
                  f"{stats['seqs']:>8,} seqs  {stats['host_windows']:>6,} win  "
                  f"tier1 {stats['tier1_pct']:5.1f}%  tier2 {stats['tier2_pct']:4.1f}%  "
                  f"none {stats['unlabelled_pct']:4.1f}%  {stats['seconds']:6.1f}s",
                  flush=True)

    elapsed = time.perf_counter() - started
    if results:
        frame = pd.DataFrame(results).sort_values("device")
        frame.to_csv(os.path.join(args.out, "extract_summary.csv"), index=False)
        print(f"\n{len(results)} device(s) in {elapsed/60:.1f} min "
              f"({total_bytes/1e6/elapsed:.0f} MB/s wall clock)")
        print(f"  packets      {frame['packets'].sum():>12,}")
        print(f"  flows        {frame['flows'].sum():>12,}")
        print(f"  sequences    {frame['seqs'].sum():>12,}")
        print(f"  host windows {frame['host_windows'].sum():>12,}")
        weighted = (frame["tier1_pct"] * frame["packets"]).sum() / max(frame["packets"].sum(), 1)
        none = (frame["unlabelled_pct"] * frame["packets"]).sum() / max(frame["packets"].sum(), 1)
        print(f"  labelled by exact key {weighted:.1f}%, unlabelled {none:.1f}%")
        print(f"  summary -> {os.path.join(args.out, 'extract_summary.csv')}")

    if failures:
        print(f"\n{len(failures)} device(s) FAILED:")
        for device, message in failures:
            print(f"  {device}: {message}")
        return 1
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
