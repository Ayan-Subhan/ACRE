"""Tier 2 (``pkt_pgd``): a differentiable copy of the Gotham extractor, for PGD on packets.

Tier 1 turned ART's feature edits into packet edits by rule. Tier 2 optimises the packet
edits themselves: the edits are variables, this module computes from them the inputs of
the three view models (view A's causal flow rows, view B's tokens, view C's host
windows), and a gradient of the deployed rule's decision flows back to the packets.

THE VARIABLES (``Space``), all in [0, 1], one change for every capture point that saw a
packet, keyed exactly as ``gotham_packets.apply_edits`` keys its edits:

* ``x_pad``  per eligible attacker packet (connection key, its k-th attacker packet):
             bytes added = round(x * (1500 - length)). ``Edits.conn_pkt_pad``.
* ``x_psh``  per attacker TCP data segment without PSH: PSH set when x > 0.5.
             ``Edits.conn_pkt_psh``.
* ``u``      per (attacker host, class, minute of the attack): the minute's send
             schedule stretched by s = cap ** u, cap the class's floor. ``Edits.pace``.

Split and spoofing are discrete; a run fixes them (``Edits.split``), and they reach the
copy through the changed capture it is built on.

HOW THE COPY STAYS EXACT. Which flow, minute, token slot and host window a packet falls
in is discrete. Those memberships are read from a trace of the real extractor run on the
changed capture (``TracingExtractor``: a ``DeviceExtractor`` that records them) and held
fixed until the next re-sync. Everything that varies continuously with the variables
(lengths, send times, the PSH count) is recomputed here with the extractor's formulas.
Rounding (bytes, microseconds, the PSH bit, view B's size bin) passes the exact value
forward and the gradient of the unrounded value back (straight-through, as BPDA). At the
variables of the last re-sync the copy reproduces the extractor: the tests and
scripts/35's gates check it.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np
import pandas as pd

from ...extract.gotham import SEQ_LEN, WINDOW_SECONDS, DeviceExtractor, size_bin
from .gotham_packets import (MAX_IP_LEN, MINUTE_US, PSH, TCP, UDP, Edits, _ffill_by_group,
                             attacker_rows, conn_keys, flow_groups)

SYN_B, ACK_B, FIN_B, RST_B, URG_B = 0x02, 0x10, 0x01, 0x04, 0x20
TRACE_FIELDS = ("uid", "fwd", "block", "slot", "start", "opened", "hwin")
A_FEATS = ["duration_s", "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd", "len_min",
           "len_max", "len_mean", "len_std", "iat_mean", "iat_std", "iat_min", "iat_max",
           "syn", "ack", "fin", "rst", "psh", "urg", "bytes_per_s", "pkts_per_s"]
C_FEATS = ["pkts_out", "bytes_out", "syn_out", "flows_started", "n_dsts", "n_dports",
           "syn_share", "gap_mean_s", "gap_cv", "ipt_mean_s", "ipt_cv"]
# the smallest IP length of each size bin 1..15, found with the extractor's own function
BIN_EDGES = np.array([min(L for L in range(0, 2000) if size_bin(L) >= k) for k in range(1, 16)], np.float64)
LOG15 = math.log(1.5)


# ------------------------------------------------------------------ the trace
class TracingExtractor(DeviceExtractor):
    """``DeviceExtractor`` that also records, for every row it is driven with, the
    memberships the copy holds fixed. The views it produces are unchanged.

    uid     the flow the packet joined          fwd     sent by the flow's initiator
    block   the flow's window after the packet (a packet earlier than the flow's current
            window is counted in that window, as the extractor counts it)
    slot    its token position in the flow's first 32, or -1
    start   its position in its host window's list of flow starts, or -1
    opened  it opened a flow                     hwin    its own window (us // 60 s)
    Non-IP rows carry -1 everywhere."""

    def __init__(self, device, labels):
        super().__init__(device, labels)
        self.trace = {k: [] for k in TRACE_FIELDS}

    def _non_ip(self) -> None:
        super()._non_ip()
        for k in TRACE_FIELDS:
            self.trace[k].append(-1)

    def _step(self, us, src, dst, sport, dport, proto, length, flags, label_id, tier):
        window = int(us // 1_000_000 // WINDOW_SECONDS)
        key = (((src, dst, sport, dport, proto)) if (src, sport) <= (dst, dport)
               else ((dst, src, dport, sport, proto)))
        st = self.open_flows.get(key)
        tok0 = len(st[21]) if st is not None else 0
        h = self.hosts.get((src, window))
        s0 = len(h.starts) if h is not None else 0
        super()._step(us, src, dst, sport, dport, proto, length, flags, label_id, tier)
        now = self.open_flows[key]
        t = self.trace
        t["uid"].append(now[32])
        t["fwd"].append(int(src == now[24] and sport == now[25]))
        t["block"].append(now[28])
        t["slot"].append(tok0 if len(now[21]) > tok0 else -1)
        t["start"].append(s0 if len(self.hosts[(src, window)].starts) > s0 else -1)
        t["opened"].append(int(st is None))
        t["hwin"].append(window)

    def trace_arrays(self) -> dict:
        return {k: np.asarray(v, np.int64) for k, v in self.trace.items()}


def trace_capture(device: str, labels, table: dict, scenario: str):
    """(extractor, trace) of one packet table."""
    ex = TracingExtractor(device, labels)
    ex.consume_packets(table, scenario)
    return ex, ex.trace_arrays()


# ------------------------------------------------------------------ the variables
KEY_COLS = ["a", "b", "pa", "pb", "p", "k"]


def _keys_frame(keys: pd.MultiIndex, ordinal: np.ndarray) -> pd.DataFrame:
    return pd.DataFrame({"a": np.asarray(keys.get_level_values(0), np.int64),
                         "b": np.asarray(keys.get_level_values(1), np.int64),
                         "pa": np.asarray(keys.get_level_values(2), np.int64),
                         "pb": np.asarray(keys.get_level_values(3), np.int64),
                         "p": np.asarray(keys.get_level_values(4), np.int64),
                         "k": np.asarray(ordinal, np.int64)})


@dataclass
class CaptureVars:
    """One clean capture, in its own row numbering: which variable drives each row."""
    att: np.ndarray            # rows the attacker controls
    reply_src: np.ndarray      # for a reply, the attacker row whose shift it takes; else -1
    pad_var: np.ndarray        # index into x_pad, or -1
    room: np.ndarray           # bytes padding can add (1500 - length) on pad rows
    psh_var: np.ndarray        # index into x_psh, or -1
    pace_var0: np.ndarray      # index into u of the row's (host, class) bucket 0, or -1
    bucket: np.ndarray         # the row's minute of its attack (-1: none)


class Space:
    """The edit variables of one attack scenario over the captures that saw it.

    ``captures`` are clean packet tables; ``names`` their label names (one list for all,
    or one list per capture: devices number labels differently); ``hosts`` the
    scenario's attacker addresses; ``t0`` (host, class) -> first send over every capture;
    ``caps`` class -> floor on the slowdown (with 'default')."""

    def __init__(self, captures: list[dict], names: list, hosts: set[int], t0: dict,
                 caps: dict):
        self.t0, self.caps = t0, caps
        pad_parts, psh_parts, byte_parts, per = [], [], [], []
        nb: dict = {}
        per_names = names if names and isinstance(names[0], (list, tuple)) else [names] * len(captures)
        for tab, names in zip(captures, per_names):
            n = len(tab["us"])
            group = flow_groups(tab)
            att, cls = attacker_rows(tab, names, hosts, group)
            us = np.asarray(tab["us"]).astype(np.int64)
            length = np.asarray(tab["length"]).astype(np.int64)
            proto = np.asarray(tab["proto"]).astype(np.int64)
            payload = np.asarray(tab["payload"]).astype(np.int64)
            flags = np.asarray(tab["flags"]).astype(np.int64)
            src = np.asarray(tab["src"]).astype(np.int64)
            idx = np.flatnonzero(att)
            keys = conn_keys(tab)[idx]
            code = pd.factorize(keys)[0] if len(idx) else np.empty(0, np.int64)
            o = np.lexsort((idx, us[idx], code))                   # apply_edits' ordinal
            ordv = np.empty(len(idx), np.int64)
            ordv[o] = pd.Series(code[o]).groupby(code[o]).cumcount().to_numpy() if len(idx) else ordv
            elig = ((payload[idx] > 0) | (proto[idx] == UDP)) & (length[idx] < MAX_IP_LEN)
            data = (proto[idx] == TCP) & (payload[idx] > 0) & ((flags[idx] & PSH) == 0)
            pad_parts.append(_keys_frame(keys[elig], ordv[elig]).assign(room=MAX_IP_LEN - length[idx][elig]))
            psh_parts.append(_keys_frame(keys[data], ordv[data]))
            byte_parts.append(_keys_frame(keys, ordv).assign(len=length[idx]))
            # minutes of each (host, class) attack, anchored at its first send
            b = np.full(n, -1, np.int64)
            for (h, c) in pd.MultiIndex.from_arrays([src[idx], cls[idx].astype(str)]).unique():
                key = (int(h), str(c))
                if key not in t0:
                    continue
                m = idx[(src[idx] == h) & (cls[idx] == c)]
                b[m] = us[m] // MINUTE_US - int(t0[key]) // MINUTE_US
                nb[key] = max(nb.get(key, 0), int(b[m].max()) + 1)
            # replies take the shift of the attacker send before them in their connection
            order = np.lexsort((np.arange(n), group))
            has_att = np.isin(group, np.unique(group[att]))
            reply = has_att & ~att & (np.asarray(tab["ip"]) == 1)
            sr = _ffill_by_group(group, np.where(att, np.arange(n), np.nan).astype(float), order, fill=np.nan)
            reply_src = np.where(reply & np.isfinite(sr), np.nan_to_num(sr, nan=-1.0), -1).astype(np.int64)
            per.append((att, cls, idx, keys, ordv, elig, data, reply_src, b, src))
        P = pd.concat(pad_parts, ignore_index=True)
        P = P.groupby(KEY_COLS, sort=False)["room"].min().reset_index()
        S = pd.concat(psh_parts, ignore_index=True).drop_duplicates(ignore_index=True)
        # the attacker's clean bytes, each packet once however many capture points saw it
        self.att_bytes = float(pd.concat(byte_parts, ignore_index=True).drop_duplicates(KEY_COLS)["len"].sum())
        self.pad_index = pd.MultiIndex.from_frame(P[KEY_COLS])
        self.pad_room = P["room"].to_numpy(np.float64)
        self.psh_index = pd.MultiIndex.from_frame(S[KEY_COLS])
        # pace: one variable per (host, class, bucket)
        self.pace_keys = sorted(nb)
        self.pace_off = np.r_[0, np.cumsum([nb[k] for k in self.pace_keys])].astype(np.int64)
        kpos = {k: i for i, k in enumerate(self.pace_keys)}
        n_u = int(self.pace_off[-1])
        self.u_logcap, self.u_cap = np.zeros(n_u), np.ones(n_u)
        self.u_base, self.u_start, self.u_delta = np.zeros(n_u), np.zeros(n_u), np.zeros(n_u)
        for i, k in enumerate(self.pace_keys):
            a, z = self.pace_off[i], self.pace_off[i + 1]
            cap = float(caps.get(k[1], caps["default"]))
            base = int(t0[k])
            m0 = base // MINUTE_US
            start = np.concatenate([np.array([base], np.int64),
                                    (m0 + np.arange(1, z - a + 1, dtype=np.int64)) * MINUTE_US]).astype(float)
            self.u_logcap[a:z], self.u_cap[a:z] = math.log(cap), cap
            self.u_base[a:z], self.u_start[a:z], self.u_delta[a:z] = base, start[:-1], np.diff(start)
        self.n_pad, self.n_psh, self.n_u = len(self.pad_room), len(self.psh_index), n_u
        self.vars: list[CaptureVars] = []
        for att, cls, idx, keys, ordv, elig, data, reply_src, b, src in per:
            n = len(att)
            pad_var, room = np.full(n, -1, np.int64), np.zeros(n)
            if elig.any():
                pv = self.pad_index.get_indexer(pd.MultiIndex.from_frame(_keys_frame(keys[elig], ordv[elig])))
                pad_var[idx[elig]], room[idx[elig]] = pv, self.pad_room[pv]
            psh_var = np.full(n, -1, np.int64)
            if data.any():
                psh_var[idx[data]] = self.psh_index.get_indexer(
                    pd.MultiIndex.from_frame(_keys_frame(keys[data], ordv[data])))
            pace0 = np.full(n, -1, np.int64)
            for (h, c) in pd.MultiIndex.from_arrays([src[idx], cls[idx].astype(str)]).unique():
                key = (int(h), str(c))
                if key in kpos:
                    pace0[idx[(src[idx] == h) & (cls[idx] == c)]] = self.pace_off[kpos[key]]
            self.vars.append(CaptureVars(att, reply_src, pad_var, room, psh_var, pace0, b))

    # -- variables <-> Edits
    def zeros(self) -> dict:
        return {"x_pad": np.zeros(self.n_pad), "x_psh": np.zeros(self.n_psh), "u": np.zeros(self.n_u)}

    def uniform(self, pad: int = 0, slow: float = 1.0) -> dict:
        """A uniform setting (pad bytes, slowdown) as variables, within the floors."""
        x = self.zeros()
        if self.n_pad and pad:
            x["x_pad"] = np.minimum(1.0, pad / np.maximum(self.pad_room, 1.0))
        if self.n_u and slow > 1:
            x["u"] = np.minimum(1.0, math.log(slow) / np.maximum(self.u_logcap, 1e-12))
        return x

    def pace_values(self, u: np.ndarray) -> np.ndarray:
        """s = cap ** u. Pass the copy's own values (``Twin.pace``) to ``edits`` when the
        re-sync must match the copy bit for bit."""
        return np.minimum(np.maximum(np.exp(np.asarray(u) * self.u_logcap), 1.0), self.u_cap)

    def pad_bytes(self, x_pad: np.ndarray) -> np.ndarray:
        return np.round(np.clip(np.asarray(x_pad), 0.0, 1.0) * self.pad_room)

    def edits(self, x: dict, split: dict | None = None, s: np.ndarray | None = None) -> Edits:
        """The variables as one ``Edits`` (per-connection padding and PSH, per-minute pace)."""
        e = Edits()
        pad = self.pad_bytes(x["x_pad"]).astype(np.int64)
        if (pad > 0).any():
            F = self.pad_index.to_frame(index=False)
            F["v"] = pad
            F = F[F.v > 0]
            for key, g in F.groupby(KEY_COLS[:5], sort=False):
                arr = np.zeros(int(g.k.max()) + 1, np.int64)
                arr[g.k.to_numpy()] = g.v.to_numpy()
                e.conn_pkt_pad[tuple(int(v) for v in key)] = arr.tolist()
        on = np.asarray(x["x_psh"]) > 0.5
        if on.any():
            F = self.psh_index.to_frame(index=False)[on]
            for key, g in F.groupby(KEY_COLS[:5], sort=False):
                arr = np.zeros(int(g.k.max()) + 1, bool)
                arr[g.k.to_numpy()] = True
                e.conn_pkt_psh[tuple(int(v) for v in key)] = arr.tolist()
        s = self.pace_values(x["u"]) if s is None else np.asarray(s)
        for i, k in enumerate(self.pace_keys):
            v = s[self.pace_off[i]:self.pace_off[i + 1]]
            if (v > 1.0).any():
                e.pace[k] = [float(a) for a in v]
        e.split = dict(split or {})
        return e

    def cost(self, x: dict, clean_bytes: float) -> dict:
        """What the variables cost, in the sweep's units (bytes % over the attacker's clean
        bytes, rate lost at the slowest minute)."""
        pad = float(self.pad_bytes(x["x_pad"]).sum())
        s = self.pace_values(x["u"])
        return {"bytes_added_pct": 100.0 * pad / max(clean_bytes, 1.0),
                "rate_loss_pct": 100.0 * (1.0 - 1.0 / float(s.max())) if len(s) else 0.0,
                "psh_set": int((np.asarray(x["x_psh"]) > 0.5).sum())}


# ------------------------------------------------------------------ one capture's plan
def _ord_within(code: np.ndarray) -> np.ndarray:
    """Position of each element among the earlier elements with the same code."""
    return pd.Series(code).groupby(code).cumcount().to_numpy() if len(code) else np.empty(0, np.int64)


def _factorize_pair(a: np.ndarray, b: np.ndarray):
    """Codes of the (a, b) pairs in order of first appearance, and the pairs' two levels
    (empty-safe: pandas cannot build an empty two-level index)."""
    if not len(a):
        e = np.empty(0, np.int64)
        return e, e.copy(), e.copy()
    codes, keys = pd.factorize(pd.MultiIndex.from_arrays([a, b]))
    return (codes.astype(np.int64), np.asarray(keys.get_level_values(0), np.int64),
            np.asarray(keys.get_level_values(1), np.int64))


def _prev_same(code: np.ndarray) -> np.ndarray:
    """Index of the previous element with the same code, -1 for the first."""
    out = np.full(len(code), -1, np.int64)
    if len(code):
        s = pd.Series(np.arange(len(code))).groupby(code).shift(1)
        ok = s.notna().to_numpy()
        out[ok] = s.to_numpy()[ok].astype(np.int64)
    return out


def _first_of(code: np.ndarray, n: int) -> np.ndarray:
    out = np.zeros(n, np.int64)
    out[code[::-1]] = np.arange(len(code))[::-1]
    return out


def _last_of(code: np.ndarray, n: int) -> np.ndarray:
    out = np.zeros(n, np.int64)
    out[code] = np.arange(len(code))
    return out


@dataclass
class Plan:
    """Index arrays of the copy for one changed capture: ``out`` = apply_edits of the
    clean table at the re-sync's variables, ``trace`` = the tracing extractor on ``out``.
    P is every packet of a live flow (one with a packet the variables move) or of a live
    host window (one whose sender has such a packet), in the extractor's order."""
    capture: int
    P: np.ndarray               # rows of ``out``
    # packets of P
    len0: np.ndarray; pad: np.ndarray; room: np.ndarray; psh0: np.ndarray; psh_var: np.ndarray
    kind: np.ndarray; att: np.ndarray; us0: np.ndarray; fixed_us: np.ndarray
    # attacker sends the copy times (clean rows)
    a_us0: np.ndarray; a_pace: np.ndarray
    # view A: packets of live flows (positions in P), blocks = causal rows
    f_pos: np.ndarray; f_block: np.ndarray; f_prev: np.ndarray; f_fwd: np.ndarray
    b_uid: np.ndarray; b_window: np.ndarray; b_flow: np.ndarray; b_last: np.ndarray
    b_first: np.ndarray; b_nf: np.ndarray; b_nb: np.ndarray; b_ngap: np.ndarray
    b_flags: np.ndarray; b_fwd_win: np.ndarray; b_bwd_win: np.ndarray; b_proto: np.ndarray
    pair_row: np.ndarray; pair_blk: np.ndarray
    # view B: tokens of the live flows that keep a sequence, and each block's cut
    t_seq: np.ndarray; t_slot: np.ndarray; t_fpos: np.ndarray; t_dir: np.ndarray; t_flags: np.ndarray
    n_seq: int; b_seq: np.ndarray; b_cut: np.ndarray
    # view C: live host windows
    h_src: np.ndarray; h_win: np.ndarray; h_pos: np.ndarray; h_seg: np.ndarray; h_prev: np.ndarray
    h_const: np.ndarray; g_pos: np.ndarray; g_prev: np.ndarray; g_seg: np.ndarray
    h_nstart: np.ndarray; h_gap_def: np.ndarray; h_ipt_def: np.ndarray


def build_plan(k: int, clean: dict, out: dict, trace: dict, cv: CaptureVars) -> Plan:
    ip = np.asarray(out["ip"]) == 1
    row = np.asarray(out["row"]).astype(np.int64)
    orig = row >= 0
    r = np.where(orig, row, 0)
    vary = ip & orig & (cv.att[r] | (cv.reply_src[r] >= 0))
    uid, hwin = trace["uid"], trace["hwin"]
    src = np.asarray(out["src"]).astype(np.int64)
    live_uid = np.unique(uid[vary])
    live_h = pd.MultiIndex.from_arrays([src[vary], hwin[vary]]).unique()
    in_h = ip & pd.MultiIndex.from_arrays([src, hwin]).isin(live_h)
    P = np.flatnonzero((ip & np.isin(uid, live_uid)) | in_h)          # processing order
    pr = row[P]
    po = pr >= 0
    prr = np.where(po, pr, 0)
    L_clean = np.asarray(clean["length"]).astype(np.int64)
    us_clean = np.asarray(clean["us"]).astype(np.int64)
    fl_clean = np.asarray(clean["flags"]).astype(np.int64)
    len0 = np.where(po, L_clean[prr], np.asarray(out["length"])[P]).astype(np.float64)
    pad = np.where(po, cv.pad_var[prr], -1)
    room = np.where(po, cv.room[prr], 0.0)
    psh_var = np.where(po, cv.psh_var[prr], -1)
    flags = np.where(po, fl_clean[prr], np.asarray(out["flags"])[P]).astype(np.int64)
    psh0 = ((flags & PSH) > 0).astype(np.float64)
    # times: 0 fixed (the re-sync's value), 1 an attacker send, 2 a reply
    kind = np.zeros(len(P), np.int64)
    is_a = po & cv.att[prr]
    is_r = po & ~is_a & (cv.reply_src[prr] >= 0)
    kind[is_a], kind[is_r] = 1, 2
    need = np.unique(np.r_[prr[is_a], cv.reply_src[prr[is_r]]]).astype(np.int64)
    apos = pd.Series(np.arange(len(need)), index=need)
    att = np.full(len(P), -1, np.int64)
    att[is_a] = apos.reindex(prr[is_a]).to_numpy()
    att[is_r] = apos.reindex(cv.reply_src[prr[is_r]]).to_numpy()
    us0 = np.where(po, us_clean[prr], 0).astype(np.float64)
    fixed_us = np.asarray(out["us"])[P].astype(np.float64)
    a_us0 = us_clean[need].astype(np.float64)
    a_pace = np.where(cv.pace_var0[need] >= 0, cv.pace_var0[need] + cv.bucket[need], -1)

    # ---- view A
    f_pos = np.flatnonzero(np.isin(uid[P], live_uid))
    fu, fb = uid[P][f_pos], trace["block"][P][f_pos]
    f_block, b_uid, b_window = _factorize_pair(fu, fb)
    nb = len(b_uid)
    f_flow, flows = pd.factorize(fu)
    nflow = len(flows)
    b_flow = np.asarray(pd.Index(flows).get_indexer(b_uid), np.int64)
    f_prev = _prev_same(f_flow)
    f_fwd = trace["fwd"][P][f_pos] > 0
    fl = flags[f_pos]
    cnt = lambda w: np.bincount(f_block, weights=w, minlength=nb)     # noqa: E731
    b_nf, b_nb, b_ngap = cnt(f_fwd), cnt(~f_fwd), cnt(f_prev >= 0)
    b_flags = np.stack([cnt((fl & bit) > 0) for bit in (SYN_B, ACK_B, FIN_B, RST_B, URG_B)], axis=1)
    # the window's own packets per side, for crediting rows to hosts (device_rows)
    b_fwd_win, b_bwd_win = b_nf.copy(), b_nb.copy()
    b_last = _last_of(f_block, nb)
    b_first = _first_of(f_flow, nflow)[b_flow]
    # blocks are numbered as they first appear, so flows interleave: list each flow's
    # blocks in order (``by_flow``), then row i pairs with its flow's first pos_i + 1
    pos = _ord_within(b_flow)
    by_flow = np.lexsort((pos, b_flow))
    start = np.searchsorted(b_flow[by_flow], b_flow, side="left")
    reps = pos + 1
    pair_row = np.repeat(np.arange(nb), reps)
    pair_blk = by_flow[np.repeat(start, reps) + (np.arange(int(reps.sum())) - np.repeat(np.cumsum(reps) - reps, reps))]
    b_proto = np.asarray(out["proto"])[P][f_pos][b_first] if nb else np.empty(0, np.int64)

    # ---- view B: flows with >= 2 packets keep a sequence of their first 32
    slot = trace["slot"][P][f_pos]
    has = slot >= 0
    n_pk = np.bincount(f_flow, minlength=nflow)
    seq_ok = n_pk >= 2
    seq_of = np.full(nflow, -1, np.int64)
    seq_of[seq_ok] = np.arange(int(seq_ok.sum()))
    tk = has & seq_ok[f_flow]
    t_seq, t_slot, t_fpos = seq_of[f_flow[tk]], slot[tk], np.flatnonzero(tk)
    t_dir = f_fwd[tk].astype(np.float64)
    t_flags = fl[tk]
    b_seq = seq_of[b_flow]
    # a row's cut: the tokens appended by the end of its window
    tok_blk = fb[tk]
    b_cut = np.zeros(nb, np.int64)
    ok = b_seq >= 0
    if ok.any():
        w0 = min(int(tok_blk.min()), int(b_window[ok].min()))
        key = t_seq.astype(np.int64) * (1 << 32) + (tok_blk - w0)       # sequence, then window
        key.sort()
        lo = np.searchsorted(key, b_seq[ok].astype(np.int64) * (1 << 32), side="left")
        hi = np.searchsorted(key, b_seq[ok].astype(np.int64) * (1 << 32) + (b_window[ok] - w0), side="right")
        b_cut[ok] = hi - lo

    # ---- view C: every packet of the live host windows
    hk = pd.MultiIndex.from_arrays([src[P], hwin[P]])
    h_pos = np.flatnonzero(hk.isin(live_h)) if len(P) else np.empty(0, np.int64)
    h_seg, h_src, h_win = _factorize_pair(src[P][h_pos], hwin[P][h_pos])
    nh = len(h_src)
    h_prev = _prev_same(h_seg)
    dst = np.asarray(out["dst"]).astype(np.int64)[P][h_pos]
    dport = np.asarray(out["dport"]).astype(np.int64)[P][h_pos]
    flh = flags[h_pos]
    cnth = lambda w: np.bincount(h_seg, weights=w, minlength=nh)     # noqa: E731
    pk = cnth(np.ones(len(h_pos)))
    syn = cnth(((flh & SYN_B) > 0) & ((flh & ACK_B) == 0))
    opened = cnth(trace["opened"][P][h_pos] > 0)
    nd = pd.Series(dst).groupby(h_seg).nunique().reindex(range(nh)).to_numpy(np.float64)
    ndp = pd.Series(dport).groupby(h_seg).nunique().reindex(range(nh)).to_numpy(np.float64)
    h_const = np.stack([pk, syn, opened, nd, ndp, np.where(pk > 0, syn / np.maximum(pk, 1), 0.0)], axis=1)
    # flow starts sorted by their time at the re-sync: that order is held fixed
    srows = np.flatnonzero(trace["start"][P][h_pos] >= 0)
    srows = srows[np.lexsort((fixed_us[h_pos][srows], h_seg[srows]))]
    sseg = h_seg[srows]
    sprev = _prev_same(sseg)
    keep = sprev >= 0
    g_pos, g_prev, g_seg = srows[keep], srows[sprev[keep]], sseg[keep]
    h_nstart = np.bincount(sseg, minlength=nh)
    t_h = fixed_us[h_pos]
    gm = pd.Series((t_h[g_pos] - t_h[g_prev]) / 1e6).groupby(g_seg).mean().reindex(range(nh)).to_numpy()
    h_gap_def = np.stack([h_nstart >= 3, (h_nstart >= 3) & (np.nan_to_num(gm) > 0)], axis=1)
    ipt_n = pk - 1
    isum = pd.Series(np.where(h_prev >= 0, t_h - t_h[np.maximum(h_prev, 0)], 0.0) / 1e6).groupby(h_seg).sum()
    imean = isum.reindex(range(nh)).to_numpy() / np.maximum(ipt_n, 1)
    h_ipt_def = np.stack([ipt_n >= 2, (ipt_n >= 2) & (imean > 0)], axis=1)
    return Plan(k, P, len0, pad, room, psh0, psh_var, kind, att, us0, fixed_us, a_us0, a_pace,
                f_pos, f_block, f_prev, f_fwd, b_uid, b_window, b_flow, b_last, b_first,
                b_nf, b_nb, b_ngap, b_flags, b_fwd_win, b_bwd_win, b_proto, pair_row, pair_blk,
                t_seq, t_slot, t_fpos, t_dir, t_flags, int(seq_ok.sum()), b_seq, b_cut,
                h_src, h_win, h_pos, h_seg, h_prev, h_const, g_pos, g_prev, g_seg,
                h_nstart, h_gap_def, h_ipt_def)


# ------------------------------------------------------------------ the copy (TensorFlow)
def _tf():
    import tensorflow as tf
    return tf


def _st_round(x):
    tf = _tf()
    return x + tf.stop_gradient(tf.round(x) - x)


def _safe_sqrt(v):
    tf = _tf()
    ok = v > 0
    return tf.where(ok, tf.sqrt(tf.where(ok, v, tf.ones_like(v))), tf.zeros_like(v))


def _safe_div(a, b, ok):
    tf = _tf()
    b = tf.convert_to_tensor(b, tf.float64)
    return tf.where(ok, a / tf.where(ok, b, tf.ones_like(b)), tf.zeros_like(a))


def size_bin_st(L, exact=True):
    """The extractor's size bin of IP length L (exact forward), with the gradient of
    1 + log(L / 64) / log(1.5) below 1514 bytes. Below 64 bytes every length is bin 0;
    the curve is continued there unclipped (it only steers), so small packets, such as a
    C2 session's, are pulled toward bin 1 at 65 bytes instead of having no gradient."""
    tf = _tf()
    cont = 1.0 + tf.math.log(tf.maximum(L, 1.0) / 64.0) / LOG15
    cont = tf.where(L < 1514.0, tf.minimum(cont, 15.0), tf.stop_gradient(tf.minimum(cont, 15.0)))
    if not exact:
        return cont
    hard = tf.reduce_sum(tf.cast(L[:, None] >= BIN_EDGES[None, :], tf.float64), axis=1)
    return cont + tf.stop_gradient(hard - cont)


class Twin:
    """Views A, B and C of the live flows and host windows of the plans, as functions of
    the variables. ``exact=False`` drops the straight-through rounding (for checking the
    gradient by finite differences)."""

    def __init__(self, space: Space, plans: list[Plan]):
        self.space, self.plans = space, plans

    def pace(self, u):
        tf = _tf()
        sp = self.space
        return tf.minimum(tf.maximum(tf.exp(u * sp.u_logcap), 1.0), sp.u_cap)

    def packets(self, x_pad, x_psh, u, exact=True):
        """Per plan: (length, time in us, PSH bit) of every packet of P; and s."""
        tf = _tf()
        sp = self.space
        if sp.n_u:
            s = self.pace(u)
            d = s * sp.u_delta
            # per attack, as apply_edits sums it (a few attacks per scenario)
            cum = tf.concat([tf.cumsum(d[a:z], exclusive=True)
                             for a, z in zip(sp.pace_off[:-1], sp.pace_off[1:])], axis=0)
        else:
            s = cum = tf.zeros(0, tf.float64)
        out = []
        for p in self.plans:
            n = len(p.P)
            on = p.pad >= 0
            xv = tf.gather(x_pad, np.where(on, p.pad, 0)) if sp.n_pad else tf.zeros(n, tf.float64)
            pad = tf.clip_by_value(xv, 0.0, 1.0) * p.room
            pad = _st_round(pad) if exact else pad
            L = p.len0 + tf.where(on, pad, tf.zeros_like(pad))
            # attacker send times: base + round(cum[b] + s[b] (us - start[b])), as apply_edits
            if len(p.a_us0):
                has = p.a_pace >= 0
                j = np.where(has, p.a_pace, 0)
                if sp.n_u:
                    off = tf.gather(cum, j) + tf.gather(s, j) * (p.a_us0 - sp.u_start[j])
                    off = _st_round(off) if exact else off
                    ta = tf.where(has, sp.u_base[j] + off, tf.constant(p.a_us0))
                else:
                    ta = tf.constant(p.a_us0)
                ja = np.maximum(p.att, 0)
                tsel = tf.gather(ta, ja)
                a0 = p.a_us0[ja]
                t = tf.where(p.kind == 1, tsel, tf.where(p.kind == 2, p.us0 + (tsel - a0), tf.constant(p.fixed_us)))
            else:
                t = tf.constant(p.fixed_us)
            son = p.psh_var >= 0
            xs = tf.gather(x_psh, np.where(son, p.psh_var, 0)) if sp.n_psh else tf.zeros(n, tf.float64)
            xs = tf.clip_by_value(xs, 0.0, 1.0)
            xs = _st_round(xs) if exact else xs
            psh = p.psh0 + tf.where(son, (1.0 - p.psh0) * xs, tf.zeros_like(xs))
            out.append((L, t, psh))
        return out, s

    # -- view A
    def view_a(self, pk):
        """Per plan: (n_blocks, 21) flow statistics of every causal row, float64."""
        tf = _tf()
        res = []
        for p, (L, t, psh) in zip(self.plans, pk):
            nb = len(p.b_uid)
            if nb == 0:
                res.append(tf.zeros((0, 21), tf.float64))
                continue
            Lf, tt, pf = tf.gather(L, p.f_pos), tf.gather(t, p.f_pos), tf.gather(psh, p.f_pos)
            seg = p.f_block
            gon = p.f_prev >= 0
            gap = tf.where(gon, (tt - tf.gather(tt, np.maximum(p.f_prev, 0))) / 1e6, tf.zeros_like(tt))
            inf = tf.constant(np.inf, tf.float64) * tf.ones_like(gap)
            S = lambda v: tf.math.unsorted_segment_sum(v, seg, nb)            # noqa: E731
            blk_lsum, blk_lsq = S(Lf), S(Lf * Lf)
            blk_bf = S(tf.where(p.f_fwd, Lf, tf.zeros_like(Lf)))
            blk_lmin = tf.math.unsorted_segment_min(Lf, seg, nb)
            blk_lmax = tf.math.unsorted_segment_max(Lf, seg, nb)
            blk_gsum, blk_gsq, blk_psh = S(gap), S(gap * gap), S(pf)
            blk_gmin = tf.math.unsorted_segment_min(tf.where(gon, gap, inf), seg, nb)
            blk_gmax = tf.math.unsorted_segment_max(tf.where(gon, gap, -inf), seg, nb)
            pr, pb = p.pair_row, p.pair_blk
            R = lambda v: tf.math.unsorted_segment_sum(tf.gather(v, pb), pr, nb)      # noqa: E731
            Rmin = lambda v: tf.math.unsorted_segment_min(tf.gather(v, pb), pr, nb)   # noqa: E731
            Rmax = lambda v: tf.math.unsorted_segment_max(tf.gather(v, pb), pr, nb)   # noqa: E731
            cn = lambda w: np.bincount(pr, weights=w[pb], minlength=nb)               # noqa: E731
            nf, nbw, ng = cn(p.b_nf), cn(p.b_nb), cn(p.b_ngap)
            flg = [cn(p.b_flags[:, i]) for i in range(5)]
            n = nf + nbw
            lsum, lsq, bf = R(blk_lsum), R(blk_lsq), R(blk_bf)
            bb = lsum - bf
            lmin, lmax = Rmin(blk_lmin), Rmax(blk_lmax)
            gsum, gsq, psh_n = R(blk_gsum), R(blk_gsq), R(blk_psh)
            has_g = ng > 0
            gmn = tf.where(has_g, Rmin(blk_gmin), tf.zeros(nb, tf.float64))
            gmx = tf.where(has_g, tf.maximum(Rmax(blk_gmax), 0.0), tf.zeros(nb, tf.float64))
            dur = (tf.gather(tt, p.b_last) - tf.gather(tt, p.b_first)) / 1e6
            mean = lsum / n
            var = tf.maximum(lsq / n - mean * mean, 0.0)
            iat_mean = _safe_div(gsum, ng, has_g)
            iat_var = tf.where(has_g, tf.maximum(_safe_div(gsq, ng, has_g) - iat_mean * iat_mean, 0.0),
                               tf.zeros(nb, tf.float64))
            pos = dur > 0
            c = lambda a: tf.constant(np.asarray(a, np.float64))              # noqa: E731
            res.append(tf.stack([dur, c(nf), c(nbw), bf, bb, lmin, lmax, mean, _safe_sqrt(var),
                                 iat_mean, _safe_sqrt(iat_var), gmn, gmx,
                                 c(flg[0]), c(flg[1]), c(flg[2]), c(flg[3]), psh_n, c(flg[4]),
                                 _safe_div(bf + bb, dur, pos), _safe_div(c(n), dur, pos)], axis=1))
        return res

    # -- view B
    def view_b(self, pk, exact=True):
        """Per plan: (n_seq, 32, 8) tokens of every live sequence, channels as
        scripts/25 encode_seq (direction, size bin / 15, FIN SYN RST PSH ACK URG), before
        the cut and the mask."""
        tf = _tf()
        res = []
        for p, (L, t, psh) in zip(self.plans, pk):
            if p.n_seq == 0:
                res.append(tf.zeros((0, SEQ_LEN, 8), tf.float64))
                continue
            Lt = tf.gather(tf.gather(L, p.f_pos), p.t_fpos)
            pt = tf.gather(tf.gather(psh, p.f_pos), p.t_fpos)
            bits = [((p.t_flags >> b) & 1).astype(np.float64) for b in range(6)]
            chans = [tf.constant(p.t_dir), size_bin_st(Lt, exact) / 15.0] + \
                    [tf.constant(bits[b]) if b != 3 else pt for b in range(6)]
            vals = tf.stack(chans, axis=1)                                   # (n_tok, 8)
            idx = np.stack([p.t_seq, p.t_slot], axis=1)
            res.append(tf.scatter_nd(idx, vals, (p.n_seq, SEQ_LEN, 8)))
        return res

    @staticmethod
    def encode_rows(seq, seq_idx, cut):
        """scripts/26 encode_cut of rows that read sequence ``seq_idx`` up to ``cut``:
        (n, 32, 9) float32, tokens past the cut zeroed, mask channel last."""
        tf = _tf()
        mask = tf.constant((np.arange(SEQ_LEN)[None, :] < np.asarray(cut)[:, None]).astype(np.float64))
        X = tf.gather(seq, seq_idx) * mask[:, :, None]
        return tf.cast(tf.concat([X, mask[:, :, None]], axis=2), tf.float32)

    # -- view C
    def view_c(self, pk):
        """Per plan: (n_hw, 11) host features in C_FEATS order, float64; undefined
        values are 0 here and their absence is in the plan's *_def masks."""
        tf = _tf()
        res = []
        for p, (L, t, psh) in zip(self.plans, pk):
            nh = len(p.h_src)
            if nh == 0:
                res.append(tf.zeros((0, 11), tf.float64))
                continue
            Lh, th = tf.gather(L, p.h_pos), tf.gather(t, p.h_pos)
            bytes_out = tf.math.unsorted_segment_sum(Lh, p.h_seg, nh)
            # gaps between flow starts (sorted at the re-sync)
            if len(p.g_pos):
                g = (tf.gather(th, p.g_pos) - tf.gather(th, p.g_prev)) / 1e6
                ng = np.bincount(p.g_seg, minlength=nh).astype(np.float64)
                gdef = ng > 0
                gmean = _safe_div(tf.math.unsorted_segment_sum(g, p.g_seg, nh), ng, gdef)
                dev = g - tf.gather(gmean, p.g_seg)
                gstd = _safe_sqrt(_safe_div(tf.math.unsorted_segment_sum(dev * dev, p.g_seg, nh), ng, gdef))
            else:
                gmean = gstd = tf.zeros(nh, tf.float64)
            gap_mean = tf.where(p.h_gap_def[:, 0], gmean, tf.zeros(nh, tf.float64))
            gap_cv = tf.where(p.h_gap_def[:, 1], _safe_div(gstd, gmean, p.h_gap_def[:, 1]), tf.zeros(nh, tf.float64))
            # inter-packet times within the window, in processing order
            on = p.h_prev >= 0
            ipt = tf.where(on, (th - tf.gather(th, np.maximum(p.h_prev, 0))) / 1e6, tf.zeros_like(th))
            n_i = p.h_const[:, 0] - 1
            idef = p.h_ipt_def[:, 0]
            isum = tf.math.unsorted_segment_sum(ipt, p.h_seg, nh)
            isq = tf.math.unsorted_segment_sum(ipt * ipt, p.h_seg, nh)
            imean = _safe_div(isum, n_i, idef)
            ivar = tf.maximum(_safe_div(isq, n_i, idef) - imean * imean, 0.0)
            ipt_mean = tf.where(idef, imean, tf.zeros(nh, tf.float64))
            ipt_cv = tf.where(p.h_ipt_def[:, 1], _safe_div(_safe_sqrt(ivar), imean, p.h_ipt_def[:, 1]),
                              tf.zeros(nh, tf.float64))
            c = lambda j: tf.constant(p.h_const[:, j])                         # noqa: E731
            res.append(tf.stack([c(0), bytes_out, c(1), c(2), c(3), c(4), c(5),
                                 gap_mean, gap_cv, ipt_mean, ipt_cv], axis=1))
        return res


# ------------------------------------------------------------------ reading the extractor
def extractor_blocks(ex: DeviceExtractor) -> pd.DataFrame:
    """The extractor's causal rows keyed (uid, window): the flow's final record at its
    last window and every intermediate snapshot, with the 21 statistics."""
    f = ex.flows_frame()
    s = ex.snaps_frame(f)
    fin = f[["uid", "last_window"] + A_FEATS].rename(columns={"last_window": "window"})
    mid = s[["uid", "window"] + A_FEATS] if len(s) else pd.DataFrame(columns=["uid", "window"] + A_FEATS)
    return pd.concat([mid, fin], ignore_index=True)


def extractor_tokens(ex: DeviceExtractor) -> dict:
    """uid -> (32, 3) tokens of every flow that kept a sequence."""
    f = ex.flows_frame()
    ids, tok, _ = ex.seqs_array()
    uid_of = dict(zip(f["flow_id"].to_numpy(), f["uid"].to_numpy()))
    return {int(uid_of[i]): tok[j] for j, i in enumerate(ids)}
