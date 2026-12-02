"""Realizable attacks on Gotham: change the attacker's own packets, then re-extract.

The feature-space attacks of ``attacks/gotham.py`` edit a view model's input. Here the
attacker edits PACKETS, and the views are recomputed from them by the extractor itself
(``DeviceExtractor.consume_packets`` in ``acre/extract/gotham.py``), so every feature
an attack moves is one a real capture of that traffic would show.

The unit is a packet table: one row per frame of one capture, ``PACKET_FIELDS`` of the
extractor, in file order. An attacker is a (scenario, host) that sends attack-labelled
packets. It controls only the packets it sends that carry an attack label of the five
classes (``ATTACK_CLASSES``), in connections it opened (``attacker_rows``: Gotham labels
a victim's replies with the attack too); everything else in the capture is kept, with one
exception that follows from physics: a victim's reply comes a fixed lag after the
attacker packet it answers, so when the attacker sends later the reply moves with it.

Three actions, theta = (pad, slow, split), set per attack class:

* ``pad``   bytes added to every attacker packet that carries a payload (and every UDP
            packet), up to an IP length of 1500; TCP control packets with no payload are
            left alone, as padding a bare SYN would make it a data packet.
            ``PAD_MAX`` pads to 1500.
* ``slow``  the attacker sends at 1/slow of its rate: its send times are stretched
            about the attack's first packet, t' = t0 + slow (t - t0), with t0 shared by
            every capture that saw the attack. Capped per class by the functional floor
            (a flood at under half its rate is no longer the flood).
* ``split`` connection churn: a connection the attacker opened carries at most
            ``split`` attacker packets, then continues on a fresh source port. TCP pays
            for it with the handshake (SYN, SYN-ACK, ACK) of every new connection and the
            FIN exchange closing the old one, with sizes and round-trip time copied from
            the connection's own handshake; UDP is just re-keyed; other protocols are not
            split. Application-level session setup (a telnet banner, an SSH key exchange)
            is not replayed, so the cost of churn is a lower bound.

``apply`` returns the changed table, sorted the way a capture of it would be, and
``check`` verifies every invariant above on the result.

``apply_edits`` is the general form the gradient-guided attacks use: the same actions,
set per MINUTE of each attack (and padding optionally per connection), plus the PSH flag
on data segments, which TCP allows on any of them. Edits are indexed by time and by
connection, never by row, because one packet is seen by several capture points in
Gotham, and every capture must see the same change. A uniform ``Edits`` is ``apply``'s
theta exactly (``apply`` is a wrapper over it).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from ...extract.gotham import PACKET_DTYPES, PACKET_FIELDS, canonical_label

ATTACK_CLASSES = ("Recon", "C2", "BruteForce", "DDoS", "ToolTransfer")
MAX_IP_LEN = 1500
PAD_MAX = -1                    # pad every eligible packet up to MAX_IP_LEN
ICMP, TCP, UDP = 1, 6, 17
SYN, ACK, FIN, PSH = 0x02, 0x10, 0x01, 0x08
MINUTE_US = 60_000_000          # the extractor's window length
SPOOFABLE = ("DDoS",)           # a flood needs no answer; every other class does
SPOOF_BASE = 0xC6120001         # 198.18.0.1: forged sources come from 198.18.0.0/15
SPOOF_SPAN = 1 << 17
DEFAULT_RTT_US = 1000
CTRL_LEN = 52                   # a bare ACK or FIN with timestamps


@dataclass(frozen=True)
class Theta:
    pad: int = 0                # bytes, or PAD_MAX
    slow: float = 1.0           # >= 1
    split: int = 0              # attacker packets per connection; 0 = never split

    def is_zero(self) -> bool:
        return self.pad == 0 and self.slow == 1.0 and self.split == 0

    def tag(self) -> str:
        pad = "max" if self.pad == PAD_MAX else str(self.pad)
        return f"pad{pad}_slow{self.slow:g}_split{self.split}"


@dataclass
class Edits:
    """Per-minute actions of each attack, keyed by (attacker host, class).

    Bucket b of an attack is the b-th epoch minute from the minute of its first send t0
    (bucket 0 runs from t0 to the end of that minute), so buckets line up with the
    extractor's windows. Every per-bucket array may be shorter than the attack: its last
    value then holds for the rest, so a length-1 array is a uniform setting.

    Keys may also be (ANY, cls), for every host of the class without a key of its own.

    pace      (host, cls) -> stretch of the send schedule in each bucket, >= 1: a bucket
              of the original attack is sent over pace[b] minutes
    pad       (host, cls) -> bytes added per eligible packet in each bucket (>= 1500 or
              PAD_MAX: pad to 1500)
    conn_pad  connection key (``conn_key``) -> bytes per bucket; overrides ``pad`` on
              that connection
    conn_pkt_pad  connection key -> bytes for the attacker's k-th packet of it (its send
              order); overrides both, for the packets it covers. A packet's place in its
              connection is the same at every capture point, so this is still one change.
    psh       (host, cls) -> per bucket, set PSH on the attacker's TCP data segments
    conn_pkt_psh  connection key -> per attacker packet of it, set PSH (data segments)
    spoof     (host, cls) -> per bucket, the number of source addresses the flood is sent
              from (1: its own only). Only ``SPOOFABLE`` classes: the others need the
              victim's answers. Each packet keeps its own address or takes one of n - 1
              forged ones, fixed by its connection and its place in it (so every capture
              point sees the same address); the victim's replies go to that address.
              A spoofed class is never split (a forged source completes no handshake).
    split     cls -> attacker packets per connection before churning (0: never)
    """
    pace: dict = field(default_factory=dict)
    pad: dict = field(default_factory=dict)
    conn_pad: dict = field(default_factory=dict)
    psh: dict = field(default_factory=dict)
    split: dict = field(default_factory=dict)
    conn_pkt_pad: dict = field(default_factory=dict)
    conn_pkt_psh: dict = field(default_factory=dict)
    spoof: dict = field(default_factory=dict)


def conn_key(src, dst, sport, dport, proto) -> tuple:
    """The extractor's order-independent five-tuple of one connection."""
    if (src, sport) <= (dst, dport):
        return (int(src), int(dst), int(sport), int(dport), int(proto))
    return (int(dst), int(src), int(dport), int(sport), int(proto))


ANY = "*"                       # Edits key (ANY, cls): every attacker host of the class


def _get(d: dict, key: tuple):
    return d[key] if key in d else d.get((ANY, key[1]))


def _flatten(values):
    """Ragged per-connection arrays as (values, offsets, lengths)."""
    arrs = [np.atleast_1d(np.asarray(v)) for v in values]
    lens = np.fromiter((len(a) for a in arrs), np.int64, len(arrs))
    off = np.r_[0, np.cumsum(lens)[:-1]].astype(np.int64)
    flat = np.concatenate(arrs) if arrs else np.empty(0)
    return flat, off, lens


def _at(arr, b: np.ndarray) -> np.ndarray:
    a = np.atleast_1d(np.asarray(arr))
    return a[np.minimum(b, len(a) - 1)]


def clamp(theta: Theta, cls: str, max_slow: dict[str, float]) -> Theta:
    """theta as the class may use it: slow is capped by the class's floor."""
    return Theta(theta.pad, min(float(theta.slow), float(max_slow.get(cls, max_slow["default"]))),
                 theta.split)


# ------------------------------------------------------------------ who is who
def packet_class(table: dict, names: list[str]) -> np.ndarray:
    """Canonical label of every row ('' for unlabelled)."""
    lut = np.array([canonical_label(n) if n else "" for n in names] + [""], dtype=object)
    lid = np.asarray(table["label_id"]).astype(np.int64)
    return lut[np.where(lid >= 0, lid, len(names))]


def attacker_rows(table: dict, names: list[str], hosts: set[int],
                  group: np.ndarray | None = None) -> tuple[np.ndarray, np.ndarray]:
    """(mask of rows the attacker controls, their class). ``hosts`` are the addresses
    that send attack-labelled packets in this scenario.

    The attacker controls the attack-labelled packets of the connections it OPENS (sends
    the first packet of). Gotham labels a victim's replies with the attack too, so a
    brute-forced device is itself an 'attack host'; in the brute-forcer's connection its
    packets are replies, which keep their lag, not sends it can reschedule. A device that
    is infected and then floods or scans still controls the connections it opens.

    ICMP errors (a gateway's unreachable answering a scan) have a five-tuple of their own,
    so they 'open' a connection; an ICMP packet from X to Y is a reply whenever Y sends
    attack packets to X."""
    cls = packet_class(table, names)
    src = np.asarray(table["src"])
    m = (np.asarray(table["ip"]) == 1) & np.isin(src, list(hosts)) & np.isin(cls, ATTACK_CLASSES)
    if m.any():
        g = flow_groups(table) if group is None else group
        first = np.full(g.max() + 1, len(g), np.int64)
        np.minimum.at(first, g, np.arange(len(g)))
        m &= src == src[first[g]]
        dst, proto = np.asarray(table["dst"]), np.asarray(table["proto"])
        icmp = m & (proto == ICMP)
        if icmp.any():
            sends = m & (proto != ICMP)                 # sends of connections opened
            pair = lambda a, b: (a.astype(np.uint64) << np.uint64(32)) | b.astype(np.uint64)
            m[icmp] = ~np.isin(pair(dst[icmp], src[icmp]), pair(src[sends], dst[sends]))
    return m, cls


def conn_keys(table: dict) -> pd.MultiIndex:
    """``conn_key`` of every row."""
    src, dst = np.asarray(table["src"]), np.asarray(table["dst"])
    sp, dp = np.asarray(table["sport"]), np.asarray(table["dport"])
    lo_first = (src < dst) | ((src == dst) & (sp <= dp))
    a = np.where(lo_first, src, dst)
    b = np.where(lo_first, dst, src)
    pa = np.where(lo_first, sp, dp)
    pb = np.where(lo_first, dp, sp)
    return pd.MultiIndex.from_arrays([a, b, pa, pb, np.asarray(table["proto"])])


def flow_groups(table: dict) -> np.ndarray:
    """A connection id per row: the extractor's order-independent five-tuple key."""
    return pd.factorize(conn_keys(table))[0].astype(np.int64)


def _ffill_by_group(group: np.ndarray, values: np.ndarray, order: np.ndarray, fill=0.0):
    """Within each group, in ``order``, carry the last non-NaN value forward."""
    s = pd.Series(values[order])
    out = s.groupby(group[order]).ffill().fillna(fill).to_numpy()
    res = np.empty_like(out)
    res[order] = out
    return res


# ------------------------------------------------------------------ the transform
def apply(table: dict, names: list[str], hosts: set[int], theta_of: dict[str, Theta],
          t0: dict[tuple[int, str], int]) -> tuple[dict, pd.DataFrame]:
    """Apply per-class actions to the attacker's packets of one capture.

    ``theta_of`` maps class -> (already clamped) Theta; ``t0`` maps (host, class) to the
    attack's first send time over every capture. Returns the new table (with an
    ``inserted`` column marking packets the attack added) and per-(host, class) cost.
    """
    edits = Edits()
    for c, th in theta_of.items():
        edits.pace[(ANY, c)] = [float(th.slow)]
        edits.pad[(ANY, c)] = [MAX_IP_LEN if th.pad == PAD_MAX else int(th.pad)]
        edits.split[c] = int(th.split)
    return apply_edits(table, names, hosts, edits, t0)


def apply_edits(table: dict, names: list[str], hosts: set[int], edits: Edits,
                t0: dict[tuple[int, str], int],
                max_slow: dict[str, float] | None = None) -> tuple[dict, pd.DataFrame]:
    """Apply per-minute ``Edits`` to the attacker's packets of one capture.

    ``t0`` maps (host, class) to the attack's first send over every capture; buckets
    and the send schedule are anchored there, so every capture of the attack sees the
    same change. ``max_slow`` (class -> cap, with a 'default') clips every pace to the
    class's floor. Returns what ``apply`` returns."""
    n = len(table["us"])
    group = flow_groups(table)
    att, cls = attacker_rows(table, names, hosts, group)
    src = np.asarray(table["src"]).astype(np.int64)
    us = np.asarray(table["us"]).astype(np.int64)
    length = np.asarray(table["length"]).astype(np.int64).copy()
    proto = np.asarray(table["proto"]).astype(np.int64)
    payload = np.asarray(table["payload"]).astype(np.int64)
    sport = np.asarray(table["sport"]).astype(np.int64).copy()
    dport = np.asarray(table["dport"]).astype(np.int64).copy()
    flags = np.asarray(table["flags"]).astype(np.int64)

    pad = np.zeros(n, np.int64)
    split = np.zeros(n, np.int64)
    new_us = us.copy()
    psh = np.zeros(n, bool)
    peak = {}                                   # (host, class) -> largest pace it used
    spoof_n = np.ones(n, np.int64)
    spoofed = {}                                # (host, class) -> most addresses it used
    for c in np.unique(cls[att]):
        mc = att & (cls == c)
        split[mc] = int(edits.split.get(c, 0))
        cap = None if max_slow is None else float(max_slow.get(c, max_slow["default"]))
        for h in np.unique(src[mc]):
            key = (int(h), str(c))
            m = np.flatnonzero(mc & (src == h))
            base = int(t0[key]) if key in t0 else int(us[m].min())
            m0 = base // MINUTE_US
            b = us[m] // MINUTE_US - m0
            if (a := _get(edits.pad, key)) is not None:
                pad[m] = _at(a, b)
            if str(c) in SPOOFABLE and (a := _get(edits.spoof, key)) is not None:
                spoof_n[m] = np.maximum(_at(a, b).astype(np.int64), 1)
                spoofed[key] = int(spoof_n[m].max())
                if spoofed[key] > 1:
                    split[m] = 0
            if (a := _get(edits.psh, key)) is not None:
                psh[m] = _at(a, b).astype(bool)
            if (a := _get(edits.pace, key)) is not None:
                if key not in t0:
                    raise KeyError(f"no first send time for {key}: pacing needs one")
                s = np.atleast_1d(np.asarray(a, float))
                nb = int(b.max()) + 1
                s = np.maximum(s[np.minimum(np.arange(nb), len(s) - 1)], 1.0)
                if cap is not None:
                    s = np.minimum(s, cap)
                # int64 throughout: np.r_ would make a Python int int32 on Windows
                start = np.concatenate([np.array([base], np.int64),
                                        (m0 + np.arange(1, nb + 1, dtype=np.int64)) * MINUTE_US]).astype(float)
                cum = np.r_[0.0, np.cumsum(s * np.diff(start))]
                new_us[m] = base + np.round(cum[b] + s[b] * (us[m] - start[b])).astype(np.int64)
                peak[key] = float(s[np.unique(b)].max())
    # per-connection edits, looked up in bulk (a flood opens millions of connections)
    if edits.conn_pad or edits.conn_pkt_pad or edits.conn_pkt_psh:
        am = np.flatnonzero(att)
        ckeys = conn_keys(table)[am]
    if edits.conn_pad:
        pos = pd.Index(list(edits.conn_pad)).get_indexer(ckeys)
        sel, p_sel = am[pos >= 0], pos[pos >= 0]
        if len(sel):
            flat, off, lens = _flatten(edits.conn_pad.values())
            m0 = np.empty(len(sel), np.int64)                # the attack's first minute, per row
            pair = pd.MultiIndex.from_arrays([src[sel], cls[sel].astype(str)])
            for (h, c) in pair.unique():
                m = np.flatnonzero((src[sel] == h) & (cls[sel] == c))
                key = (int(h), str(c))
                m0[m] = (int(t0[key]) if key in t0 else int(us[sel][m].min())) // MINUTE_US
            b = np.clip(us[sel] // MINUTE_US - m0, 0, None)
            pad[sel] = flat[off[p_sel] + np.minimum(b, lens[p_sel] - 1)]

    for which, target in ((edits.conn_pkt_pad, "pad"), (edits.conn_pkt_psh, "psh")):
        if not which:
            continue
        pos = pd.Index(list(which)).get_indexer(ckeys)
        sel, p_sel = am[pos >= 0], pos[pos >= 0]
        if not len(sel):
            continue
        o = np.lexsort((sel, us[sel], p_sel))                 # by connection, then send time
        ordinal = np.empty(len(sel), np.int64)
        ordinal[o] = pd.Series(p_sel[o]).groupby(p_sel[o]).cumcount().to_numpy()
        flat, off, lens = _flatten(which.values())
        cover = ordinal < lens[p_sel]
        v = flat[off[p_sel[cover]] + ordinal[cover]]
        if target == "pad":
            pad[sel[cover]] = v
        else:
            psh[sel[cover]] = v.astype(bool)

    # padding: eligible attacker packets only, never past 1500, never shrinking
    elig = att & ((payload > 0) | (proto == UDP)) & (length < MAX_IP_LEN)
    want = np.where(pad >= MAX_IP_LEN, MAX_IP_LEN, length + pad)
    new_len = np.where(elig & (pad > 0), np.minimum(want, MAX_IP_LEN), length)
    # PSH: any TCP data segment may carry it
    new_flags = np.where(psh & (proto == TCP) & (payload > 0), flags | PSH, flags)

    # timing: replies move with the send they follow
    order = np.lexsort((np.arange(n), group))
    shift = np.where(att, (new_us - us).astype(float), np.nan)
    flow_has_att = np.isin(group, np.unique(group[att]))
    lag_shift = _ffill_by_group(group, shift, order)
    reply = flow_has_att & ~att & (np.asarray(table["ip"]) == 1)
    new_us[reply] = us[reply] + lag_shift[reply].astype(np.int64)

    # churn: new source port every `split` attacker packets on attacker-opened flows
    first = np.full(group.max() + 1 if n else 0, -1, np.int64)
    first[group[order[::-1]]] = order[::-1]                  # first row of each group
    opener_is_att = att[first[group]] if n else att
    splittable = flow_has_att & opener_is_att & np.isin(proto, (TCP, UDP)) & (split > 0)
    seg = np.zeros(n, np.int64)
    inserted_rows = []
    if splittable.any():
        k = np.where(att, split, 0).astype(float)
        k[~att] = np.nan
        k_g = _ffill_by_group(group, k, order, fill=np.nan)
        # attacker ordinal within the group, carried to replies
        ordv = np.full(n, np.nan)
        ao = order[att[order]]
        ordv[ao] = pd.Series(group[ao]).groupby(group[ao]).cumcount().to_numpy()
        ordc = _ffill_by_group(group, ordv, order, fill=0.0)
        kk = np.nan_to_num(k_g, nan=0.0)
        seg = np.where(splittable & (kk > 0), (ordc // np.maximum(kk, 1)).astype(np.int64), 0)
        # fresh attacker-side ports, one per (group, segment > 0)
        att_side_src = src[first[group]] == src                # row sent by the opener
        newseg = splittable & (seg > 0)
        if newseg.any():
            keys = pd.factorize(pd.MultiIndex.from_arrays([group[newseg], seg[newseg]]))[0]
            used = set(np.unique(np.r_[sport[att], dport[~att & flow_has_att]]).tolist())
            pool = [p for p in range(49152, 65536) if p not in used] or list(range(49152, 65536))
            port = np.array(pool)[keys % len(pool)]
            idx = np.flatnonzero(newseg)
            sp_rows, dp_rows = idx[att_side_src[idx]], idx[~att_side_src[idx]]
            pmap = np.empty(n, np.int64)
            pmap[idx] = port
            sport[sp_rows] = pmap[sp_rows]
            dport[dp_rows] = pmap[dp_rows]
            inserted_rows = _tcp_overhead(table, group, seg, newseg, splittable, att, att_side_src,
                                          new_us, new_len, sport, dport, proto, flags, order)

    out = {k: np.asarray(table[k]).copy() for k in PACKET_FIELDS}
    # spoofing: forged sources for flood packets, and the victim answers them there
    src0 = np.asarray(table["src"]).astype(np.int64)
    dst0 = np.asarray(table["dst"]).astype(np.int64)
    new_src, new_dst = src0.copy(), dst0.copy()
    sp = att & (spoof_n > 1)
    if sp.any():
        idx = np.flatnonzero(sp)
        k = conn_keys(table)[idx]
        o = np.lexsort((idx, us[idx], pd.factorize(k)[0]))
        ordv = np.empty(len(idx), np.int64)
        kk = pd.factorize(k)[0]
        ordv[o] = pd.Series(kk[o]).groupby(kk[o]).cumcount().to_numpy()
        h = pd.util.hash_pandas_object(pd.DataFrame({
            "a": k.get_level_values(0), "b": k.get_level_values(1), "pa": k.get_level_values(2),
            "pb": k.get_level_values(3), "p": k.get_level_values(4), "o": ordv}), index=False).to_numpy()
        pick = (h % spoof_n[idx].astype(np.uint64)).astype(np.int64)        # 0: its own address
        # n - 1 forged addresses per attack: SPOOF_BASE + 0 .. n - 2
        forged = SPOOF_BASE + (pick - 1)
        new_src[idx] = np.where(pick > 0, forged, src0[idx])
        # replies follow the send before them in their connection
        fs = np.where(att, new_src.astype(float), np.nan)
        last = _ffill_by_group(group, fs, order, fill=np.nan)
        rep_rows = flow_has_att & ~att & (np.asarray(table["ip"]) == 1) & np.isfinite(last)
        rep_rows &= np.isin(dst0, src0[sp])
        new_dst[rep_rows] = last[rep_rows].astype(np.int64)
    out["src"], out["dst"] = new_src.astype(out["src"].dtype), new_dst.astype(out["dst"].dtype)
    out["us"], out["length"], out["sport"], out["dport"] = new_us, new_len, sport, dport
    out["flags"] = new_flags.astype(out["flags"].dtype)
    out["inserted"] = np.zeros(n, np.int8)
    out["row"] = np.arange(n, dtype=np.int64)          # the original row, -1 if added
    changed = (new_us != us) | (new_len != length) | (sport != np.asarray(table["sport"])) \
        | (dport != np.asarray(table["dport"])) | (new_flags != flags) | (new_src != src0) | (new_dst != dst0)
    owner = (np.empty(0, np.int64), np.empty(0, object))
    if inserted_rows:
        ins = {k: np.concatenate([r[k] for r in inserted_rows]) for k in inserted_rows[0]}
        for k in PACKET_FIELDS:
            out[k] = np.r_[out[k], ins[k].astype(out[k].dtype)]
        out["inserted"] = np.r_[out["inserted"], np.ones(len(ins["us"]), np.int8)]
        out["row"] = np.r_[out["row"], np.full(len(ins["us"]), -1, np.int64)]
        changed = np.r_[changed, np.ones(len(ins["us"]), bool)]
        owner = (ins["owner_host"], packet_class({"label_id": ins["owner_label"]}, names))
    cost = _cost(table, out, group, seg, att, cls, owner, peak)
    if len(cost):
        cost["spoofed_sources"] = [spoofed.get((int(h), str(c)), 1) for h, c in zip(cost.host, cost.cls)]
    out = _capture_order(out, changed)
    return out, cost


def _tcp_overhead(table, group, seg, newseg, splittable, att, att_side, us, length,
                  sport, dport, proto, flags, order):
    """Handshake before each new TCP segment, FIN exchange after the one it replaces."""
    n = len(us)
    tcp = newseg & (proto == TCP)
    if not tcp.any():
        return []
    src, dst = np.asarray(table["src"]), np.asarray(table["dst"])
    lid, tier = np.asarray(table["label_id"]), np.asarray(table["tier"])
    # per group: handshake sizes and rtt from the connection's own opening, if seen
    g_order = order
    df = pd.DataFrame({"g": group[g_order], "us": us[g_order], "len": length[g_order],
                       "fl": flags[g_order], "att": att[g_order], "side": att_side[g_order],
                       "lid": lid[g_order], "tier": tier[g_order]})
    syn = df[(df.fl & SYN > 0) & (df.fl & ACK == 0) & df.side].groupby("g").first()
    sa = df[(df.fl & SYN > 0) & (df.fl & ACK > 0) & ~df.side].groupby("g").first()
    vic = df[~df.side].groupby("g").first()
    a_lab = df[df.att].groupby("g").first()
    # first row of each new segment and last row of the segment before it
    segs = pd.DataFrame({"g": group, "s": seg, "us": us, "i": np.arange(n)})[splittable & (proto == TCP)]
    span = segs.groupby(["g", "s"]).agg(t_first=("us", "min"), t_last=("us", "max"), i=("i", "min"))
    span = span.reset_index()
    nxt = span[span.s > 0]
    prev = span.set_index(["g", "s"])
    rows, owners = [], []
    for g, s, t_first, i in nxt[["g", "s", "t_first", "i"]].itertuples(index=False):
        if g not in syn.index or g not in sa.index:
            continue        # never set up (a SYN or ACK flood): moving port costs no setup
        t_prev_last = prev.loc[(g, s - 1), "t_last"]
        rtt = int(np.clip(sa.loc[g, "us"] - syn.loc[g, "us"], 100, 1_000_000))
        l_syn = int(syn.loc[g, "len"])
        l_sa = int(sa.loc[g, "len"])
        a_src, a_dst = (src[i], dst[i]) if att_side[i] else (dst[i], src[i])
        a_sp, a_dp = (sport[i], dport[i]) if att_side[i] else (dport[i], sport[i])
        # the old segment's ports: the opener's port as it was in segment s-1
        j = int(prev.loc[(g, s - 1), "i"])
        o_sp, o_dp = (sport[j], dport[j]) if att_side[j] else (dport[j], sport[j])
        al, at = (int(a_lab.loc[g, "lid"]), int(a_lab.loc[g, "tier"])) if g in a_lab.index else (-1, 0)
        vl, vt = (int(vic.loc[g, "lid"]), int(vic.loc[g, "tier"])) if g in vic.index else (al, at)
        p = int(proto[i])
        t_open = max(int(t_first) - 2 * rtt, int(t_prev_last) + 1)
        spec = [  # (t, from attacker?, length, flags, src port side old/new)
            (int(t_prev_last) + rtt // 2, True, CTRL_LEN, FIN | ACK, "old"),
            (int(t_prev_last) + rtt, False, CTRL_LEN, FIN | ACK, "old"),
            (int(t_prev_last) + rtt + rtt // 2, True, CTRL_LEN, ACK, "old"),
            (t_open, True, l_syn, SYN, "new"),
            (t_open + rtt // 2, False, l_sa, SYN | ACK, "new"),
            (t_open + rtt // 2 + 1, True, CTRL_LEN, ACK, "new"),
        ]
        for t, from_att, ln, fl, side in spec:
            asp, adp = (o_sp, o_dp) if side == "old" else (a_sp, a_dp)
            s_, d_, sp_, dp_ = (a_src, a_dst, asp, adp) if from_att else (a_dst, a_src, adp, asp)
            rows.append((1, t, s_, d_, sp_, dp_, p, ln, fl, 0, al if from_att else vl,
                         at if from_att else vt))
            owners.append((int(a_src), al))
    if not rows:
        return []
    cols = list(zip(*rows))
    out = {k: np.asarray(c, dtype=PACKET_DTYPES[k]) for k, c in zip(PACKET_FIELDS, cols)}
    out["owner_host"] = np.asarray([o[0] for o in owners], np.int64)    # whose churn paid for it
    out["owner_label"] = np.asarray([o[1] for o in owners], np.int64)
    return [out]


def _capture_order(out: dict, changed: np.ndarray) -> dict:
    """Order rows as a capture of the changed traffic would: untouched rows keep their
    file order (captures are not always time-sorted, and reordering them would change
    the extraction for reasons that have nothing to do with the attack), and every
    changed or added row is placed by its new time among them."""
    n = len(out["us"])
    us = out["us"]
    keep = np.flatnonzero(~changed)
    run = np.maximum.accumulate(us[keep]) if len(keep) else np.empty(0, np.int64)
    key = np.empty(n, float)
    key[keep] = np.arange(len(keep), dtype=float)
    ch = np.flatnonzero(changed)
    key[ch] = np.searchsorted(run, us[ch], side="right") - 0.5
    # non-IP rows carry us 0: keep them where they were
    sub = np.where(changed, us, 0)
    o = np.lexsort((np.arange(n), sub, key))
    return {k: v[o] for k, v in out.items()}


def _cost(table, out, group, seg, att, cls, owner, peak) -> pd.DataFrame:
    """Per (attacker host, class): what the change cost, in physical units. ``out`` is in
    the order apply built it: the original rows, then the inserted ones, whose
    (attacker, class) ``owner`` gives. ``peak`` is the largest pace each attack used:
    the rate it lost at its slowest minute."""
    rows = []
    n0 = len(table["us"])
    a2 = np.zeros(len(out["us"]), bool)
    a2[:n0] = att                                   # the same packets, now changed
    c2 = np.r_[cls, np.full(len(out["us"]) - n0, "", dtype=object)]
    own_h, own_c = owner
    src0, src1 = np.asarray(table["src"]), np.asarray(out["src"])
    for (h, c), _ in pd.Series(1, index=pd.MultiIndex.from_arrays([src0[att], cls[att]])).groupby(level=[0, 1]):
        m0 = att & (src0 == h) & (cls == c)
        m1 = np.r_[m0, np.zeros(len(out["us"]) - n0, bool)]     # the same packets, changed
        # int64: packet lengths are uint16, and numpy on Windows sums those in 32 bits
        b0 = int(np.asarray(table["length"])[m0].astype(np.int64).sum())
        b1 = int(np.asarray(out["length"])[m1].astype(np.int64).sum())
        t0, t1 = np.asarray(table["us"])[m0], np.asarray(out["us"])[m1]
        d0 = max(int(t0.max() - t0.min()), 1) if len(t0) else 1
        d1 = max(int(t1.max() - t1.min()), 1) if len(t1) else 1
        g = group[m0]
        conn0 = len(np.unique(g))
        conn1 = len(pd.MultiIndex.from_arrays([g, seg[m0]]).unique())
        n_ins = int(((own_h == h) & (own_c == c)).sum())
        f0 = np.asarray(table["flags"])[m0]
        f1 = np.asarray(out["flags"])[:n0][m0]
        rows.append({"host": int(h), "cls": c, "packets": int(m0.sum()), "bytes": int(b0),
                     "byte_overhead_pct": 100.0 * (b1 - b0) / max(b0, 1),
                     "rate_loss_pct": 100.0 * (1.0 - 1.0 / peak.get((int(h), str(c)), 1.0)),
                     "duration_factor": d1 / d0,
                     "connections_factor": conn1 / max(conn0, 1),
                     "inserted_pct": 100.0 * n_ins / max(int(m0.sum()), 1),
                     "flags_changed_pct": 100.0 * float((f0 != f1).mean()) if len(f0) else 0.0})
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ invariants
def check(before: dict, after: dict, names: list[str], hosts: set[int]) -> list[str]:
    """Every invariant of the threat model on one changed capture; empty if all hold."""
    bad = []
    row = np.asarray(after["row"])
    orig = row >= 0
    n = len(before["us"])
    if not np.array_equal(np.sort(row[orig]), np.arange(n)):
        return ["original rows were lost or duplicated"]
    inv = np.empty(n, np.int64)
    inv[row[orig]] = np.flatnonzero(orig)              # where each original row went
    A = {k: np.asarray(after[k])[inv] for k in PACKET_FIELDS}
    B = {k: np.asarray(before[k]) for k in PACKET_FIELDS}
    att0, cls0 = attacker_rows(before, names, hosts)
    forged = lambda a: (a >= SPOOF_BASE) & (a < SPOOF_BASE + SPOOF_SPAN)     # noqa: E731
    ds = A["src"] != B["src"]
    if (ds & ~(att0 & np.isin(cls0, SPOOFABLE) & forged(A["src"]))).any():
        bad.append("a source changed other than a flood packet's, to a forged address")
    dd = A["dst"] != B["dst"]
    if (dd & ~(~att0 & forged(A["dst"]))).any():
        bad.append("a destination changed other than a reply's, to a forged address")
    for k in ("ip", "proto", "payload", "label_id", "tier"):
        if not np.array_equal(A[k], B[k]):
            bad.append(f"{k} of an original packet changed")
    att, _ = attacker_rows(before, names, hosts)
    fd = A["flags"] != B["flags"]
    data = att & (B["proto"] == TCP) & (B["payload"] > 0)
    if (fd & ~(data & (A["flags"] == (B["flags"] | PSH)))).any():
        bad.append("flags changed other than PSH on the attacker's TCP data segments")
    group = flow_groups(before)
    touched = np.isin(group, np.unique(group[att]))
    rest = ~touched
    for k in ("us", "length", "sport", "dport"):
        if not np.array_equal(A[k][rest], B[k][rest]):
            bad.append(f"{k} changed on a packet outside the attacker's connections")
    if not np.array_equal(A["length"][~att], B["length"][~att]):
        bad.append("a packet the attacker does not send changed size")
    la, lb = A["length"][att], B["length"][att]
    if (la < lb).any() or (la > np.maximum(MAX_IP_LEN, lb)).any():
        bad.append("an attacker packet shrank, or grew past 1500")
    # order within each connection is kept wherever the capture had it in time order
    o = np.lexsort((np.arange(n), group))
    same = group[o][1:] == group[o][:-1]
    was = np.diff(B["us"][o]) >= 0
    now = np.diff(A["us"][o]) >= 0
    if (same & was & ~now).any():
        bad.append("packets of one connection changed order")
    ins = ~orig
    if ins.any():
        fl = np.asarray(after["flags"])[ins]
        if not np.isin(np.asarray(after["proto"])[ins], (TCP,)).all():
            bad.append("a non-TCP packet was inserted")
        if not ((fl & (SYN | FIN | ACK)) > 0).all():
            bad.append("an inserted packet is not handshake or teardown")
    return bad
