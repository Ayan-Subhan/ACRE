"""Verify that Gotham PCAP packets can be labelled from the device's processed CSV.

The dataset's README documents `raw/metadata/*.json` for labelling, but those files are not in the
released archive. Labels therefore come from `processed/<device>.csv`, which holds one row per
packet with a `label` column. This script measures how many packets that join actually covers.

Two details decide whether the join works, and both are easy to get wrong:
  * the CSV writes ports as floats ("55114.0"), so parse with int(float(x));
  * timestamps must be compared as integer microseconds, because rounding the pcap float to six
    decimal places matches only about half the packets.

Usage, from acre/ with the repository venv:
    ..\\.venv\\Scripts\\python.exe scripts\\10_check_gotham_join.py <path-to-zip> <device> [...]

Example:
    ... scripts\\10_check_gotham_join.py D:\\GothamDataset2025.zip iotsim-city-power-1

Expect 98% or better. Anything lower is a bug to investigate, not noise to ignore.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import socket
import sys
import zipfile

import dpkt

SAMPLE_EVERY = 50
MAX_SAMPLED = 20_000
DENSE_UNTIL = 2_000   # check every packet until this many have been sampled


def csv_microseconds(stamp: str) -> int:
    """'Jan 14, 2025 18:39:55.330053000 GMT' -> integer microseconds since the epoch."""
    stamp = stamp.strip().strip('"').replace(" GMT", "")
    head, frac = stamp.split(".")
    base = dt.datetime.strptime(head, "%b %d, %Y %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return int(base.timestamp()) * 1_000_000 + int(frac[:6])


def port(row: dict, which: str) -> str:
    raw = row[f"tcp.{which}"] or row[f"udp.{which}"] or 0
    return str(int(float(raw)))


def load_labels(archive: zipfile.ZipFile, device: str) -> dict:
    """Map (microseconds, src, dst, sport, dport) -> label for one device."""
    labels = {}
    with archive.open(f"processed/{device}.csv") as handle:
        reader = csv.DictReader(io.TextIOWrapper(handle, encoding="utf-8", errors="replace"))
        for row in reader:
            key = (
                csv_microseconds(row["frame.time"]),
                row["ip.src"],
                row["ip.dst"],
                port(row, "srcport"),
                port(row, "dstport"),
            )
            labels[key] = row["label"]
    return labels


def packet_key(timestamp: float, buf: bytes):
    """Build the same key from a raw packet, or None for non-IP frames."""
    try:
        eth = dpkt.ethernet.Ethernet(buf)
    except Exception:
        return None
    ip = eth.data
    if not isinstance(ip, dpkt.ip.IP):
        return None
    layer4 = ip.data
    sport = dport = "0"
    if isinstance(layer4, (dpkt.tcp.TCP, dpkt.udp.UDP)):
        sport, dport = str(layer4.sport), str(layer4.dport)
    return (
        int(round(timestamp * 1_000_000)),
        socket.inet_ntoa(ip.src),
        socket.inet_ntoa(ip.dst),
        sport,
        dport,
    )


def check_device(archive: zipfile.ZipFile, device: str) -> tuple[int, int]:
    pcaps = sorted(n for n in archive.namelist()
                   if n.endswith(".pcap") and f"/{device}_" in n)
    if not pcaps:
        print(f"{device}: no PCAPs found")
        return 0, 0

    labels = load_labels(archive, device)
    print(f"\n{device}: {len(pcaps)} capture(s), {len(labels):,} labelled packets in the CSV")

    matched = sampled = 0
    for path in pcaps:
        scenario = path.split("/")[-2]
        hit = seen = 0
        with archive.open(path) as handle:
            try:
                reader = dpkt.pcap.Reader(handle)
            except ValueError:
                print(f"  {scenario:<18} unreadable as pcap, skipped")
                continue
            for index, (timestamp, buf) in enumerate(reader):
                # Check every packet until the sample is big enough to be meaningful,
                # then thin out so that large captures are still covered end to end.
                if seen >= DENSE_UNTIL and index % SAMPLE_EVERY:
                    continue
                key = packet_key(timestamp, buf)
                if key is None:
                    continue
                seen += 1
                if key in labels:
                    hit += 1
                if seen >= MAX_SAMPLED:
                    break
        rate = 100 * hit / seen if seen else 0.0
        flag = "" if rate >= 98 or seen == 0 else "   <-- investigate"
        print(f"  {scenario:<18} sampled {seen:>6,}   matched {rate:5.1f}%{flag}")
        matched += hit
        sampled += seen
    return matched, sampled


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("archive", help="path to GothamDataset2025.zip")
    parser.add_argument("devices", nargs="+", help="device names, e.g. iotsim-city-power-1")
    args = parser.parse_args()

    archive = zipfile.ZipFile(args.archive)
    total_matched = total_sampled = 0
    for device in args.devices:
        matched, sampled = check_device(archive, device)
        total_matched += matched
        total_sampled += sampled

    if not total_sampled:
        print("\nnothing sampled")
        return 1
    overall = 100 * total_matched / total_sampled
    print(f"\noverall: {total_matched:,}/{total_sampled:,} = {overall:.1f}% matched")
    return 0 if overall >= 98 else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
