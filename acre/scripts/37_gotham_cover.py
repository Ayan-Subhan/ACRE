"""Cover traffic against view B's mean (docs/realizable-evasion-plan.md §1a): capability L3.

Plan steps 1–2 found that no edit inside the agreed threat model (padding, PSH, timing,
splitting) lowers the Transformer's score on mirai-dos C2's connection below 0.81: its
windows stay over view B's threshold. But a window's view B score is the MEAN over the
window's flow rows, and benign flow rows score near zero, so enough benign-looking flows
beside the C2 connection would pull the mean under the threshold.

This adds such flows to real packets and judges them with the exact oracle (scripts/35's
extractor, models and clean-fitted rules), on top of a saved tier 2 edit:

  * for every C2 endpoint (an attacker host that sends packets of the attacked class), in
    every minute it sends them, ``--per-minute`` DNS exchanges with the capture's resolver:
    a 62-byte query and a 78-byte reply 1.5 ms later, each on a fresh source port, spread
    evenly over the minute, labelled Benign (the bot's own DNS traffic in the capture has
    these sizes);
  * the packets are placed by time among the capture's rows, as apply_edits places the
    packets it inserts.

This ADDS packets, which the agreed threat model forbids, so every figure is labelled L3.
The script also reports alerts on the fold's benign windows before and after, since cover
traffic that trips the detector on its own (the resolver, say) is not an evasion.

  python scripts/37_gotham_cover.py --run fold0_seed42_mirai-dos_C2_split0_rung5_sweep --per-minute 0 20 30
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import time

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


s35 = _load("gotham_pkt_pgd", "35_gotham_pkt_pgd.py")
s33, s32, f25 = s35.s33, s35.s32, s35.f25
G, T = s35.G, s35.T

MINUTE = 60_000_000
Q_LEN, R_LEN, UDP_HDR = 62, 78, 28
RTT_US = 1_500
REPORT_DIR = os.path.join(f25.ROOT, "artifacts", "reports")


def ip_int(s: str) -> int:
    return s33.ip_int(s)


NTP = "192.168.0.3"                     # the captures' NTP server (every benign port-123 flow goes there)
# shaped cover's services: (server, port, query IP length, reply IP length), the benign medians
SERVICES = {"dns": (None, 53, 62, 70), "ntp": (NTP, 123, 76, 76)}
PEER_LEN = 60                           # a one-way UDP keepalive between the two C2 endpoints


def add_cover(out: dict, names: list, hosts: set, cls_name: str, resolver: int, per_minute: int,
              port0: int = 40_000, shape: str = "even", services: tuple = ("dns",),
              seed: int = 0, ramp: int = 0, span_all: bool = True) -> tuple[dict, int]:
    """Append benign exchanges for every attacker host sending ``cls_name`` packets; return the
    reordered table and the number of packets added.

    shape "even": ``per_minute`` DNS exchanges in each minute the host sends the class, each on a
    fresh source port, evenly spaced (the first version).
    shape "random": the same, at uniformly random times in the minute.
    shape "persist": ``per_minute`` long-lived flows per host, each on its own fixed source port to
    one of ``services`` (round robin), carrying one exchange in every minute from the host's first to
    its last minute sending the class, at a random time. View B credits a flow's row to every
    window it carries a packet in, so each flow dilutes every minute, while view C sees the flows
    open only once (flows_started) and irregular timing (ipt_cv, gap_cv). Services: "dns", "ntp";
    "usual": DNS and NTP only where the host already talks to that server (no new destination);
    "peer": one-way UDP keepalives to the host's C2 peer, on the port it already sends C2 to (no new
    destination or port; the peer is the attacker's own host and answers nothing). With
    ``span_all`` False, the flows carry packets only in the host's C2 minutes."""
    if per_minute <= 0 or cls_name not in names:     # devices label differently; no such packets here
        return out, 0
    lid_cls = names.index(cls_name)
    ben = [i for i, n in enumerate(names) if n and G.canonical_label(n) == "Benign"]
    lid_ben = ben[0] if ben else 0
    lab = np.asarray(out["label_id"])
    src = np.asarray(out["src"]).astype(np.int64)
    us = np.asarray(out["us"]).astype(np.int64)
    sel = (lab == lid_cls) & np.isin(src, list(hosts))
    rng = np.random.default_rng(seed)
    rows = []

    def exchange(t, h, server, sport, dport, q, r):
        rows.append((1, t, h, server, sport, dport, 17, q, 0, q - UDP_HDR, lid_ben, 1))
        rows.append((1, t + RTT_US, server, h, dport, sport, 17, r, 0, r - UDP_HDR, lid_ben, 1))

    port = port0
    for h in np.unique(src[sel]):
        h = int(h)
        mins = np.unique(us[sel & (src == h)] // MINUTE)
        if shape in ("even", "random"):
            for m in mins:
                if shape == "even":
                    ts = [(j + 0.5) * MINUTE / per_minute for j in range(per_minute)]
                else:
                    ts = np.sort(rng.uniform(0.01, 0.99, per_minute)) * MINUTE
                for dt in ts:
                    port = port + 1 if port < 65_000 else port0
                    exchange(int(m) * MINUTE + int(dt), h, resolver, port, 53, Q_LEN, R_LEN)
        elif shape == "persist":
            ports = rng.choice(np.arange(49_152, 65_536), per_minute, replace=False)
            mine = sel & (src == h)
            svc = []
            for name in services:
                if name == "usual":       # DNS and NTP, only where this host already talks to that server
                    sent = set(np.unique(np.asarray(out["dst"])[src == h]).tolist())
                    svc += [SERVICES["dns"]] if resolver in sent else []
                    svc += [SERVICES["ntp"]] if ip_int(NTP) in sent else []
                elif name == "peer":      # one-way keepalives to the C2 peer, on the port h already sends C2 to
                    d = pd.Series(np.asarray(out["dst"])[mine]).mode().iloc[0]
                    p = pd.Series(np.asarray(out["dport"])[mine]).mode().iloc[0]
                    svc.append((int(d), int(p), PEER_LEN, None))
                else:
                    svc.append(SERVICES[name])
            if not svc:
                continue
            svc = [svc[k % len(svc)] for k in range(per_minute)]
            m0, m1 = int(mins.min()), int(mins.max())
            span = range(m0, m1 + 1) if span_all else [int(m) for m in mins]
            # with a ramp, the flows open ``ramp`` a minute in the minutes BEFORE the first C2 minute
            # (never before the capture's first packet), so no minute sees them all open at once
            lead = -(-per_minute // ramp) if ramp > 0 else 0
            first = int(us.min() // MINUTE)
            for k in range(per_minute):
                server, dport, q, r = svc[k]
                server = resolver if server is None else (server if isinstance(server, int) else ip_int(server))
                start = max(m0 - lead + k // ramp, first) if ramp > 0 else m0
                for m in [*range(start, m0), *span]:
                    t = m * MINUTE + int(rng.uniform(0.01, 0.99) * MINUTE)
                    if r is None:         # one-way: the peer (the attacker's own host) stays silent
                        rows.append((1, t, h, server, int(ports[k]), dport, 17, q, 0, q - UDP_HDR, lid_ben, 1))
                    else:
                        exchange(t, h, server, int(ports[k]), dport, q, r)
        else:
            raise ValueError(shape)
    if not rows:
        return out, 0
    cols = list(zip(*rows))
    ins = {k: np.asarray(c, dtype=G.PACKET_DTYPES[k]) for k, c in zip(G.PACKET_FIELDS, cols)}
    n0 = len(out["us"])
    new = {k: np.r_[np.asarray(out[k]), ins[k]] for k in G.PACKET_FIELDS}
    new["inserted"] = np.r_[np.asarray(out["inserted"]), np.ones(len(rows), np.int8)]
    new["row"] = np.r_[np.asarray(out["row"]), np.full(len(rows), -1, np.int64)]
    changed = np.r_[np.zeros(n0, bool), np.ones(len(rows), bool)]
    return G._capture_order(new, changed), len(rows)


def flood_minutes(outs: list, names_of: list, hosts: set) -> dict:
    """Minutes in which each attacker host sends flood (DDoS) packets, over every capture."""
    F: dict[int, set] = {}
    for out, names in zip(outs, names_of):
        att, cls = G.attacker_rows(out, names, hosts)
        m = att & (cls == "DDoS")
        if not m.any():
            continue
        df = pd.DataFrame({"h": np.asarray(out["src"])[m].astype(np.int64),
                           "w": np.asarray(out["us"])[m].astype(np.int64) // MINUTE}).drop_duplicates()
        for h, g in df.groupby("h"):
            F.setdefault(int(h), set()).update(g.w.tolist())
    return F


def hold_c2(out: dict, names: list, hosts: set, flood: dict, offset_us: int = 1_000_000,
            before: dict | None = None) -> tuple[dict, dict]:
    """Timing only (L1): the bot and its C2 server keep quiet on C2 while the bot floods.

    A C2 packet whose minute m has an endpoint flooding in m or m - 1 links its window to a
    flood window in view C's graph ('talk' with the peer's window of the same minute, 'prev'
    from the host's previous minute). Every packet of a C2 connection from such a packet on
    is delayed, by one offset per connection that grows only where needed, to 1 s into the
    first minute with no such flood: order and every gap inside a burst are kept, the bursts
    only start later. Nothing is sent earlier and no packet is added or removed."""
    cls = G.packet_class(out, names)
    src, dst = np.asarray(out["src"]).astype(np.int64), np.asarray(out["dst"]).astype(np.int64)
    us = np.asarray(out["us"]).astype(np.int64)
    c2 = (cls == "C2") & np.isin(src, list(hosts)) & (np.asarray(out["ip"]) == 1)
    info = {"held": 0, "max_delay_s": 0.0}
    if not c2.any() or not flood:
        return out, info
    group = G.flow_groups(out)
    if before is not None:
        # a split edit turns one connection into several: hold by the ORIGINAL connection, which is
        # what check() keeps in order; an inserted row (a split's handshake or teardown) goes with
        # the original connection of the piece it belongs to, so it moves with that piece's data
        row = np.asarray(out["row"]).astype(np.int64)
        g0 = G.flow_groups(before)
        orig = row >= 0
        piece_to_orig = pd.Series(g0[row[orig]], index=group[orig]).groupby(level=0).first()
        mapped = piece_to_orig.reindex(group).to_numpy()
        fallback = g0.max() + 1 + group
        group = np.where(orig, g0[np.maximum(row, 0)],
                         np.where(np.isnan(mapped), fallback, np.nan_to_num(mapped))).astype(np.int64)
    new_us = us.copy()
    for g in np.unique(group[c2]):
        idx = np.flatnonzero(group == g)
        idx = idx[np.argsort(us[idx], kind="stable")]
        ends = {int(src[idx[0]]), int(dst[idx[0]])}
        bad = set()
        for h in ends:
            for w in flood.get(h, ()):
                bad.update((w, w + 1))
        if not bad:
            continue
        off = 0
        for i in idx:
            t = us[i] + off
            m = t // MINUTE
            if m in bad:
                while m in bad:
                    m += 1
                off = m * MINUTE + offset_us - us[i]
            new_us[i] = us[i] + off
    moved = new_us != us
    if not moved.any():
        return out, info
    assert (new_us >= us).all(), "a packet was sent earlier"
    res = {k: np.asarray(v).copy() for k, v in out.items()}
    res["us"] = new_us.astype(np.asarray(out["us"]).dtype)
    info = {"held": int(moved.sum()), "max_delay_s": round(float((new_us - us).max()) / 1e6, 1)}
    return G._capture_order(res, moved), info


def verdict(att, x: dict, per_minute: int, resolver: int, cls_name: str, hold: bool = False,
            shape: str = "even", services: tuple = ("dns",), seed: int = 0, ramp: int = 0,
            keep: bool = False, span_all: bool = True):
    """Attack.sync's oracle, with cover added after the attacker's edits (no copy context);
    with ``hold``, C2 packets in or just after the bot's flood minutes are delayed first."""
    t_start = time.time()
    tw0 = T.Twin(att.space, [])
    s = tw0.pace(s35.tfconst(x["u"])).numpy() if att.space.n_u else None
    edits = att.space.edits(x, att.split, s=s)
    dirs, costs, added = {}, [], 0
    by_dev = {}
    for i, (dev, k) in enumerate(att.caps):
        by_dev.setdefault(dev, []).append((i, k))
    outs = {}
    for i, (dev, k) in enumerate(att.caps):
        names = att.meta[dev]["names"]
        out, cost = G.apply_edits(att.tables[i], names, att.hosts, edits, att.t0, s35.MAX_SLOW)
        outs[i] = (out, cost)
    flood = flood_minutes([o for o, _ in outs.values()], [att.meta[d]["names"] for d, _ in att.caps], att.hosts) \
        if hold else {}
    held = {"held": 0, "max_delay_s": 0.0}
    for dev in att.clean.devices[att.fold]:
        if dev not in by_dev:
            dirs[dev] = s32.OUT
            continue
        names = att.meta[dev]["names"]
        parts = s32.load_parts(dev)
        for i, k in by_dev[dev]:
            tab = att.tables[i]
            out, cost = outs[i]
            if hold:
                out, h = hold_c2(out, names, att.hosts, flood, before=tab)
                held["held"] += h["held"]
                held["max_delay_s"] = max(held["max_delay_s"], h["max_delay_s"])
            bad = G.check(tab, out, names, att.hosts)
            if bad:
                raise AssertionError(f"{dev}: {bad}")
            out, n_add = add_cover(out, names, att.hosts, cls_name, resolver, per_minute,
                                   shape=shape, services=services, seed=seed + i, ramp=ramp,
                                   span_all=span_all)
            added += n_add
            ex, _ = T.trace_capture(dev, s32.names_only(names), out, att.sc)
            parts[k] = ex
            if len(cost):
                cost["scenario"], cost["device"] = att.sc, dev
                costs.append(cost)
        s32.write_views(s32.merge_parts(dev, names, parts), dev, att.work)
        dirs[dev] = att.work
    rb = s33.assemble(att.fold, dirs, att.clean, costs, time.time() - t_start)
    z, srows = att.score(rb)
    Wn = rb["W"]
    te = np.flatnonzero(((Wn.fold == att.fold) & Wn.active).to_numpy())
    pred = att.R.predict(z, te)
    T_ = Wn.iloc[te]
    unit = ((T_.y == 1) & (T_.scenario == att.sc) & (T_.label == att.cls)).to_numpy()
    ben = (T_.y == 0).to_numpy()
    v = {"hold C2 during floods": hold, "packets held": held["held"], "max delay s": held["max_delay_s"],
         "cover shape": shape if per_minute else "-", "services": "+".join(services) if shape == "persist" else "dns",
         "ramp per minute": ramp if shape == "persist" and per_minute else "-",
         "span": ("first to last C2 minute" if span_all else "C2 minutes") if shape == "persist" and per_minute else "-",
         "cover per minute": per_minute, "packets added": added, "windows": int(unit.sum())}
    for r in s35.RULES:
        p = np.asarray(pred[r])
        v[r] = int((p[unit] > 0).sum())
        v[f"{r} benign alerts"] = int((p[ben] > 0).sum())
    v["benign windows"] = int(ben.sum())
    v.update({k: val for k, val in att.breakdown(z, te[unit], T_[unit], {r: np.asarray(pred[r])[unit] for r in s35.RULES}).items()
              if k.startswith("view_")})
    # the resolver's windows: does the cover make it alert?
    res = (T_.meta_host.astype(str) == s35.ip_str(resolver)).to_numpy()
    v["resolver windows alerting (rung 4 / 5)"] = f"{int((np.asarray(pred['rung4'])[res] > 0).sum())} / " \
                                                  f"{int((np.asarray(pred['rung5'])[res] > 0).sum())} of {int(res.sum())}"
    ntp = (T_.meta_host.astype(str) == NTP).to_numpy()
    v["NTP server windows alerting (rung 4 / 5)"] = f"{int((np.asarray(pred['rung4'])[ntp] > 0).sum())} / " \
                                                    f"{int((np.asarray(pred['rung5'])[ntp] > 0).sum())} of {int(ntp.sum())}"
    # benign-labelled windows of the attacker's own hosts (minutes with only cover or the bot's own
    # benign traffic): an alert there still points at the attacker
    own_ben = ben & np.array([ip_int(h) in att.hosts for h in T_.meta_host.astype(str)], bool)
    for r in ("rung4", "rung5"):
        p = np.asarray(pred[r])
        hit = np.flatnonzero(own_ben & (p > 0))
        v[f"{r} alerts on attacker hosts' benign windows"] = \
            f"{len(hit)} of {int(own_ben.sum())}" + (": " + ", ".join(f"{T_.meta_host.iloc[i]}@{T_.window.iloc[i]}"
                                                                       for i in hit[:10]) if len(hit) else "")
    bd = att.breakdown(z, te[unit], T_[unit], {r: np.asarray(pred[r])[unit] for r in s35.RULES})
    v["rung4 alerting windows"] = "; ".join(f"{w['host']}@{w['window']} (C {w['margin_C']:+.1f})"
                                            for w in bd["alerting_windows"] if w["rung4"] > 0)
    p4 = np.asarray(pred["rung4"])
    hit = np.flatnonzero(unit & (p4 > 0))
    v["rung4 alerting windows (all)"] = ", ".join(f"{T_.meta_host.iloc[i]}@{T_.window.iloc[i]}" for i in hit[:20])
    v["seconds"] = round(time.time() - t_start, 1)
    if keep:                       # for diagnosis: the oracle's state behind the verdict
        return v, {"rb": rb, "z": z, "rows": srows, "pred": pred, "te": te, "T": T_, "unit": unit}
    return v


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="fold0_seed42_mirai-dos_C2_split0_rung5_sweep")
    ap.add_argument("--per-minute", nargs="+", type=int, default=[0, 20, 30])
    ap.add_argument("--resolver", default="192.168.0.2")
    ap.add_argument("--class-name", default="Mirai C&C Communication",
                    help="the attacked class's packet label (cover goes where its senders talk)")
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--hold", nargs="+", type=int, default=[0], choices=[0, 1],
                    help="1: delay C2 packets in or right after the bot's flood minutes (timing only, L1)")
    ap.add_argument("--shape", nargs="+", default=["even"], choices=["even", "random", "persist"],
                    help="even/random: N fresh DNS exchanges per C2 minute; persist: N long-lived flows per host")
    ap.add_argument("--services", default="dns", help="persist only: services round robin, e.g. dns+ntp")
    ap.add_argument("--seed", type=int, default=0, help="the cover's random times and ports")
    ap.add_argument("--ramp", nargs="+", type=int, default=[0],
                    help="persist only: open this many cover flows a minute before the first C2 minute (0: all at once)")
    ap.add_argument("--span", default="all", choices=["all", "c2"],
                    help="persist only: cover in every minute from first to last C2 minute (all), or only C2 minutes")
    args = ap.parse_args()
    services = tuple(args.services.split("+"))
    s35.set_paths(s35.PCFG["out_dir"], "standard")
    meta = json.load(open(os.path.join(s35.OUT_DIR, args.run + ".json"), encoding="utf-8"))
    x = dict(np.load(os.path.join(s35.OUT_DIR, args.run + "_x.npz")))
    clean, t0 = s33.Clean(), s33.load_t0()
    att = s35.Attack(clean, t0, meta["fold"], meta["seed"], meta["scenario"], meta["class"], meta["split"], args.threads)
    rows = []
    for hold in args.hold:
        for shape in args.shape:
            for ramp in (args.ramp if shape == "persist" else [0]):
                for n in args.per_minute:
                    if n == 0 and (shape != args.shape[0] or ramp != args.ramp[0]):
                        continue                              # no cover is the same for every shape
                    v = verdict(att, x, n, ip_int(args.resolver), args.class_name, hold=bool(hold),
                                shape=shape, services=services, seed=args.seed, ramp=ramp,
                                span_all=args.span == "all")
                    print(json.dumps(v), flush=True)
                    rows.append(v)
    D = pd.DataFrame(rows)
    tag = "_".join(map(str, args.per_minute)) + ("_hold" if 1 in args.hold else "")
    if args.shape != ["even"]:
        tag += "_" + "-".join(args.shape) + ("_" + "-".join(services) if "persist" in args.shape else "")
    if args.span != "all":
        tag += "_span-" + args.span
    if args.ramp != [0]:
        tag += "_ramp" + "-".join(map(str, args.ramp))
    out = os.path.join(REPORT_DIR, f"gotham_cover_{args.run}_{tag}.md")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(f"# Cover traffic (L3, adds packets): {args.run}\n\n"
                 f"The run's best tier 2 edit, plus benign cover exchanges from each C2 endpoint, labelled "
                 f"Benign. Shape even/random: per minute of the endpoint's C2 traffic, that many DNS exchanges "
                 f"with {args.resolver} on fresh source ports (62-byte query, 78-byte reply), evenly spaced or "
                 f"at random times. Shape persist: that many long-lived flows per endpoint ({args.services}; "
                 f"DNS 62/70 bytes to {args.resolver}, NTP 76/76 to {NTP}), each with one exchange at a random "
                 f"time in every minute from the endpoint's first to last C2 minute; with a ramp, the flows open that "
                 f"many a minute in the minutes before the first C2 minute. Judged by the exact oracle "
                 f"(seed {meta['seed']}'s models, clean-fitted rules). Beyond the agreed threat model: it adds "
                 f"packets.\n\n" + D.to_markdown(index=False) + "\n")
    print(f"wrote {out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
