"""Check the extracted Gotham views before anything is trained on them.

Runs the four checks from docs/gotham-implementation-plan.md section 3.5 across every
device that was extracted, plus a label-coverage check.

Usage, from acre/:
    ..\\.venv\\Scripts\\python.exe scripts\\12_verify_gotham_extract.py --out data\\processed\\gotham
"""
from __future__ import annotations

import argparse
import glob
import os
import sys

import numpy as np
import pandas as pd


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=os.path.join("data", "processed", "gotham"))
    args = parser.parse_args()

    flow_files = sorted(glob.glob(os.path.join(args.out, "flows", "*.parquet")))
    if not flow_files:
        print(f"no flow files under {args.out}", file=sys.stderr)
        return 2
    print(f"{len(flow_files)} device(s)\n")

    frames, host_frames, problems = [], [], []
    seq_total = 0
    for path in flow_files:
        device = os.path.basename(path)[:-8]
        flows = pd.read_parquet(path)
        frames.append(flows[["device", "scenario", "label", "label_tier",
                             "pkts_fwd", "pkts_bwd", "duration_s"]])

        # view C. Without a label here the host-window view cannot be trained, and
        # without the (meta_src, window) -> (meta_host, window) join the flow-level
        # views cannot be aggregated into the unit the meta-learner decides on. Both
        # are requirements of the stacked design, so both are checked rather than
        # assumed.
        hosts = pd.read_parquet(os.path.join(args.out, "hosts", f"{device}.parquet"))
        missing = [c for c in ("label", "label_tier", "attack_pkts",
                               "labelled_pkts", "attack_share", "window", "meta_host")
                   if c not in hosts.columns]
        if missing:
            problems.append(f"{device}: host windows lack {', '.join(missing)}")
            continue
        host_frames.append(hosts[["device", "scenario", "label", "label_tier",
                                  "attack_pkts", "labelled_pkts", "attack_share",
                                  "pkts_out", "flows_started", "gap_cv", "ipt_cv"]])

        if "window" not in flows.columns:
            problems.append(f"{device}: flows have no window column to join on")
        else:
            keys = set(zip(hosts["meta_host"], hosts["window"]))
            unmatched = sum(1 for k in zip(flows["meta_src"], flows["window"])
                            if k not in keys)
            if unmatched:
                problems.append(f"{device}: {unmatched:,} flow(s) match no host window")
        if (hosts["attack_pkts"] > hosts["labelled_pkts"]).any():
            problems.append(f"{device}: attack packets exceed labelled packets")
        if (hosts["labelled_pkts"] > hosts["pkts_out"]).any():
            problems.append(f"{device}: labelled packets exceed packets sent")
        # NaN is legal in exactly four columns, where it means "not measurable", and the
        # pattern has to match the condition that defines it. Anywhere else it is a bug,
        # and a silent sentinel instead of a NaN is the bug this replaced: a zero in a
        # periodicity column reads as perfectly regular rather than as absent.
        optional = ("gap_mean_s", "gap_cv", "ipt_mean_s", "ipt_cv")
        stray = [c for c in hosts.columns
                 if c not in optional and hosts[c].isna().any()]
        if stray:
            problems.append(f"{device}: NaN in {', '.join(stray)}")
        if (hosts["gap_mean_s"].isna() != (hosts["flows_started"] < 3)).any():
            problems.append(f"{device}: gap_mean_s absence does not match "
                            f"flows_started < 3")
        if (hosts["ipt_mean_s"].isna() != (hosts["ipt_n"] < 2)).any():
            problems.append(f"{device}: ipt_mean_s absence does not match ipt_n < 2")
        # A CV may additionally be absent where its mean is zero, which is 0/0, but never
        # where the mean is positive.
        for cv, mean in (("gap_cv", "gap_mean_s"), ("ipt_cv", "ipt_mean_s")):
            if (hosts[cv].isna() & (hosts[mean] > 0)).any():
                problems.append(f"{device}: {cv} absent where {mean} is positive")
        # ipt_n equals pkts_out - 1 by construction. Asserting it keeps the redundancy
        # from being rediscovered as a timing feature, which has already happened once.
        if (hosts["ipt_n"] != hosts["pkts_out"] - 1).any():
            problems.append(f"{device}: ipt_n is not pkts_out - 1")

        seq_path = os.path.join(args.out, "seqs", f"{device}.npz")
        with np.load(seq_path) as bundle:
            ids, tokens = bundle["flow_id"], bundle["tokens"]
        seq_total += int(ids.size)

        # check 3: join integrity, every sequence points at a real flow
        if ids.size and not np.isin(ids, flows["flow_id"].to_numpy()).all():
            problems.append(f"{device}: sequence flow_id not present in flows")
        if ids.size and tokens.shape[0] != ids.size:
            problems.append(f"{device}: {tokens.shape[0]} token rows for {ids.size} ids")
        if (flows["pkts_fwd"] < 1).any():
            problems.append(f"{device}: flow with no forward packet")
        if (flows["duration_s"] < 0).any():
            problems.append(f"{device}: negative duration")
        if flows.isna().any().any():
            problems.append(f"{device}: NaN in the flow table")

    everything = pd.concat(frames, ignore_index=True)
    print("=== labels across every device ===")
    counts = everything["label"].value_counts()
    for label, n in counts.items():
        print(f"  {label:<16} {n:>12,}  {100*n/len(everything):6.2f}%")

    unmapped = int((everything["label"] == "Unmapped").sum())
    unlabelled = int((everything["label"] == "Unlabelled").sum())
    print(f"\nflows            {len(everything):>12,}")
    print(f"sequences        {seq_total:>12,}")
    print(f"unmapped labels  {unmapped:>12,}" + ("   <-- extend LABEL_MAP" if unmapped else ""))
    print(f"unlabelled flows {unlabelled:>12,}  "
          f"({100*unlabelled/len(everything):.2f}%, no CSV row matched)")

    # Packet reconciliation. extract_summary.csv counts every packet it reads, non-IP
    # ones included, because the counter increments before the IP check in the packet
    # loop. The flow tables can only hold what became a flow. Both numbers are correct
    # and the gap is exactly the non-IP traffic, nearly all of it ARP, so asserting the
    # identity here stops the next person chasing a million-packet discrepancy that is
    # not a bug.
    in_flows = int((everything["pkts_fwd"] + everything["pkts_bwd"]).sum())
    summary_path = os.path.join(args.out, "extract_summary.csv")
    if os.path.exists(summary_path):
        summary = pd.read_csv(summary_path)
        read = int(summary["packets"].sum())
        non_ip = int(summary["non_ip"].sum())
        print(f"\npackets read     {read:>12,}")
        print(f"  non-IP         {non_ip:>12,}  ({100*non_ip/read:.2f}%, nearly all ARP)")
        print(f"  in flows       {in_flows:>12,}")
        if read - non_ip != in_flows:
            problems.append(f"packets read minus non-IP is {read - non_ip:,}, but the "
                            f"flow tables hold {in_flows:,}")
    else:
        print(f"\npackets in flows {in_flows:>12,}   (no extract_summary.csv to "
              f"reconcile against)")

    tiers = everything["label_tier"].value_counts()
    total = len(everything)
    print(f"\nlabel tier on flows: exact {100*tiers.get(1,0)/total:.2f}%  "
          f"timestamp {100*tiers.get(2,0)/total:.2f}%  none {100*tiers.get(0,0)/total:.2f}%")

    if host_frames:
        windows = pd.concat(host_frames, ignore_index=True)
        # View C counts the same packets as view A, from the sending side. If these two
        # ever disagree the views are describing different traffic and nothing built on
        # top of them can be trusted, so it is worth one line.
        in_windows = int(windows["pkts_out"].sum())
        if in_windows != in_flows:
            problems.append(f"host windows account for {in_windows:,} packets while the "
                            f"flow tables account for {in_flows:,}")
        # The point of printing both units side by side: the class balance inverts
        # between them. A flood is almost every row at the flow unit and a handful of
        # rows at the window unit, so which unit the meta-learner decides on changes
        # the learning problem rather than just the row count.
        print("\n=== the same traffic at two units ===")
        table = pd.DataFrame({
            "flows": everything["label"].value_counts(),
            "windows": windows["label"].value_counts(),
        }).fillna(0).astype("int64")
        table["flow_%"] = (100 * table["flows"] / table["flows"].sum()).round(3)
        table["window_%"] = (100 * table["windows"] / table["windows"].sum()).round(3)
        print(table.sort_values("flows", ascending=False)
                   [["flows", "flow_%", "windows", "window_%"]].to_string())

        print(f"\nhost windows     {len(windows):>12,}"
              f"   ({len(everything)/len(windows):.0f}x fewer rows than flows)")
        mixed = int(((windows["attack_share"] > 0) & (windows["attack_share"] < 1)).sum())
        print(f"mixed windows    {mixed:>12,}   ({100*mixed/len(windows):.2f}%, the only "
              f"ones where the majority rule decides anything)")
        wt = windows["label_tier"].value_counts()
        print(f"label tier on windows: exact {100*wt.get(1,0)/len(windows):.2f}%  "
              f"timestamp {100*wt.get(2,0)/len(windows):.2f}%  "
              f"none {100*wt.get(0,0)/len(windows):.2f}%")

        # How much of each periodicity feature is actually measurable. These were silent
        # zeros before, so the share was invisible and read as a real value.
        print("\nperiodicity coverage (absent means not measurable, not zero):")
        for col, why in (("gap_cv", "needs 3 flow starts"), ("ipt_cv", "needs 2 gaps")):
            absent = windows[col].isna()
            print(f"  {col:<8} measurable {100*(~absent).mean():>6.2f}%   "
                  f"absent {100*absent.mean():>6.2f}%   ({why})")

    print("\n=== flows per scenario ===")
    for scenario, n in everything["scenario"].value_counts().items():
        print(f"  {scenario:<20} {n:>12,}")

    if problems:
        print(f"\n{len(problems)} PROBLEM(S):")
        for line in problems:
            print(f"  {line}")
        return 1
    print("\nall structural checks passed")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
