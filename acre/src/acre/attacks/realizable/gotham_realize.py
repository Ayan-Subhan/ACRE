"""Feature-space ART edits on Gotham, turned into packet edits (tier 1, ``art_realized``).

scripts/30 moves the inputs of one view model at a time: a flow row of view A (21 flow
statistics), a token sequence of view B (direction, size bin and TCP flags of a flow's
first 32 packets), or the 11 host features of a window of view C. Here each edit is read
as a DEMAND on the attacker's packets, and the demands become one ``Edits``
(gotham_packets): the per-minute pace, padding per connection or per packet, the PSH
flag, and churn. The packets are then re-extracted (scripts/33 ``rebuild_unit``), so
what the models finally see is what that traffic really produces, in every view.

What an attacker cannot do is recorded, not approximated (``Ledger``):

* send fewer packets, smaller packets or sooner: counts, sizes and gaps only grow (and a
  count per window only falls by spreading the traffic over more minutes);
* change a packet's direction, or any packet the victim sends (view A's backward
  statistics, view B's backward tokens, view C's windows of victims);
* set TCP flags other than PSH on a data segment, or pad a bare control packet.

Demands that ask for slowing are combined as the geometric mean of the ratios asked
(duration, inter-arrival times, per-window counts), never more than the class's floor
allows (``apply_edits`` clips). Padding demands on one packet take the largest. A flood
(``SPOOFABLE``) meets a demand for fewer packets, SYNs or peers per window by spreading
over forged sources instead, since its floor allows only half its rate.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from .gotham_packets import (MAX_IP_LEN, MINUTE_US, SPOOFABLE, TCP, UDP, Edits,
                             attacker_rows, conn_keys, flow_groups)

FLOW_FEATS = ["duration_s", "pkts_fwd", "pkts_bwd", "bytes_fwd", "bytes_bwd", "len_min",
              "len_max", "len_mean", "len_std", "iat_mean", "iat_std", "iat_min",
              "iat_max", "syn", "ack", "fin", "rst", "psh", "urg", "bytes_per_s",
              "pkts_per_s"]
C_FEATS = ["pkts_out", "bytes_out", "syn_out", "flows_started", "n_dsts", "n_dports",
           "syn_share", "gap_mean_s", "gap_cv", "ipt_mean_s", "ipt_cv"]
DIR, SIZE, MASK = 0, 1, 8
PSH_CH = 2 + 3                       # token flag bits are FIN, SYN, RST, PSH, ACK, URG
N_SIZE_BINS = 15
REL = 1e-3                           # a relative change below this is no edit


def size_bin(length: int) -> int:
    """acre.extract.gotham.size_bin, repeated so this module needs no extractor import."""
    if length <= 64:
        return 0
    if length >= 1514:
        return 15
    return min(15, 1 + int(math.log(length / 64.0) / math.log(1.5)))


# the shortest IP length in each size bin (None: no length up to 1500 reaches it)
BIN_FLOOR = {}
for _L in range(MAX_IP_LEN, -1, -1):
    BIN_FLOOR[size_bin(_L)] = _L


@dataclass
class Ledger:
    """Per view and feature: how many edits ART made, how many the packets can follow."""
    asked: dict = field(default_factory=lambda: defaultdict(int))
    feasible: dict = field(default_factory=lambda: defaultdict(int))
    why: dict = field(default_factory=lambda: defaultdict(int))

    def add(self, view, feat, ok: bool, reason: str = ""):
        self.asked[(view, feat)] += 1
        if ok:
            self.feasible[(view, feat)] += 1
        else:
            self.why[(view, feat, reason)] += 1

    def add_n(self, view, feat, n_ok: int, n_bad: int, reason: str = ""):
        if n_ok + n_bad:
            self.asked[(view, feat)] += int(n_ok + n_bad)
            self.feasible[(view, feat)] += int(n_ok)
            if n_bad:
                self.why[(view, feat, reason)] += int(n_bad)

    def frame(self) -> pd.DataFrame:
        rows = [{"view": v, "feature": f, "edits": n, "feasible": self.feasible[(v, f)],
                 "feasible %": round(100.0 * self.feasible[(v, f)] / n, 1)}
                for (v, f), n in sorted(self.asked.items())]
        return pd.DataFrame(rows)

    def reasons(self) -> pd.DataFrame:
        return pd.DataFrame([{"view": v, "feature": f, "reason": r, "edits": n}
                             for (v, f, r), n in sorted(self.why.items())])


# ------------------------------------------------------------------ packets per unit
class Traffic:
    """What the realizer needs to know about the attacker's packets, from the clean
    packet tables of the test fold's attacked captures. Floods open millions of
    connections, so everything is kept in arrays:

    connections   attacker host, class, and its packets in send order (length, whether
                  padding can reach it, whether it is a TCP data segment), looked up in
                  bulk with ``index`` or one at a time with ``get``
    window        (host, class, device, window) -> [attacker packets, eligible packets]
    """

    def __init__(self):
        self._parts = []
        self._ready = False
        self.window: dict = defaultdict(lambda: [0, 0])

    def add_capture(self, device: str, table: dict, names: list[str], hosts: set[int]):
        group = flow_groups(table)
        att, cls = attacker_rows(table, names, hosts, group)
        if not att.any():
            return
        idx = np.flatnonzero(att)
        keys = conn_keys(table)[idx]
        code, uniq = pd.factorize(keys)
        us = np.asarray(table["us"])[idx]
        o = np.lexsort((idx, us, code))                  # by connection, then send time
        code, idx = code[o], idx[o]
        src = np.asarray(table["src"])[idx].astype(np.int64)
        length = np.asarray(table["length"])[idx].astype(np.int64)
        proto = np.asarray(table["proto"])[idx]
        payload = np.asarray(table["payload"])[idx]
        elig = ((payload > 0) | (proto == UDP)) & (length < MAX_IP_LEN)
        data = (proto == TCP) & (payload > 0)
        c = cls[idx]
        start = np.r_[0, np.flatnonzero(np.diff(code)) + 1]
        self._parts.append({"keys": uniq[code[start]], "host": src[start], "cls": c[start].astype(str),
                            "start": start, "n": np.diff(np.r_[start, len(code)]),
                            "length": length, "elig": elig, "data": data})
        self._ready = False
        win = np.asarray(table["us"])[idx] // MINUTE_US
        w = pd.DataFrame({"h": src, "c": c, "w": win, "e": elig})
        for (h, k, wi), g in w.groupby(["h", "c", "w"]):
            cell = self.window[(int(h), str(k), device, int(wi))]
            cell[0] += len(g)
            cell[1] += int(g.e.sum())

    def _finish(self):
        if self._ready:
            return
        if not self._parts:
            self.keys = pd.Index([])
            self.host = np.empty(0, np.int64)
            self.cls = np.empty(0, object)
            self.start = self.n = np.empty(0, np.int64)
            self.length, self.elig, self.data = np.empty(0, np.int64), np.empty(0, bool), np.empty(0, bool)
        else:
            off, starts = 0, []
            for p in self._parts:
                starts.append(p["start"] + off)
                off += len(p["length"])
            keys = self._parts[0]["keys"].append([p["keys"] for p in self._parts[1:]])                 if len(self._parts) > 1 else self._parts[0]["keys"]
            keep = ~keys.duplicated()                    # seen at another capture point: first wins
            self.keys = keys[keep]
            self.host = np.concatenate([p["host"] for p in self._parts])[keep]
            self.cls = np.concatenate([p["cls"] for p in self._parts])[keep]
            self.start = np.concatenate(starts)[keep]
            self.n = np.concatenate([p["n"] for p in self._parts])[keep]
            self.length = np.concatenate([p["length"] for p in self._parts])
            self.elig = np.concatenate([p["elig"] for p in self._parts])
            self.data = np.concatenate([p["data"] for p in self._parts])
        cum = lambda a: np.r_[0, np.cumsum(a.astype(np.int64))]      # noqa: E731
        ce, cd = cum(self.elig), cum(self.data)
        self.any_elig = (ce[self.start + self.n] - ce[self.start]) > 0
        self.any_data = (cd[self.start + self.n] - cd[self.start]) > 0
        self._ready = True

    def index(self, keys) -> np.ndarray:
        """Position of each connection key, -1 if the attacker did not open it."""
        self._finish()
        if not len(keys) or not len(self.keys):
            return np.full(len(keys), -1, np.int64)
        return self.keys.get_indexer(pd.MultiIndex.from_tuples(list(keys)))

    def info(self, i: int):
        """(host, class, lengths, eligible, data) of connection i, packets in send order."""
        a, b = self.start[i], self.start[i] + self.n[i]
        return int(self.host[i]), str(self.cls[i]), self.length[a:b], self.elig[a:b], self.data[a:b]

    def get(self, key):
        i = self.index([key])[0]
        return None if i < 0 else self.info(i)


def _ratio_demand(clean, target, grow: bool):
    """The slowing factor an edit asks for (>= 1), or None if it asks for no slowing.
    ``grow``: the feature grows when traffic is slowed (times); else it shrinks (counts)."""
    if not (np.isfinite(clean) and np.isfinite(target)) or clean <= 0 or target <= 0:
        return None
    r = target / clean if grow else clean / target
    return r if r > 1 + REL else None


def _geo(xs):
    return float(np.exp(np.mean(np.log(xs)))) if xs else None


class Demands:
    """Edits asked by the views, before they are merged into one ``Edits``."""

    def __init__(self, t0: dict):
        self.t0 = t0                                     # (host, class) -> first send, per scenario
        self.pace = defaultdict(list)                    # (host, cls, bucket) -> [ratios]
        self.conn_pkt_pad = defaultdict(dict)            # key -> {k: bytes}
        self.conn_pkt_psh = defaultdict(set)             # key -> {k}
        self.host_pad = defaultdict(list)                # (host, cls, bucket) -> [bytes per packet]
        self.split = defaultdict(list)                   # cls -> [packets per connection]
        self.spoof = defaultdict(list)                   # (host, cls, bucket) -> [sources]
        self.ledger = Ledger()

    def bucket(self, host, cls, window) -> int | None:
        t = self.t0.get((host, cls))
        return None if t is None else int(window - t // MINUTE_US)

    # -- view A: causal flow rows (raw units), clean and as ART left them
    def flow_rows(self, keys: list, windows: np.ndarray, X: np.ndarray, Xa: np.ndarray, traffic: Traffic):
        """Many rows at once: ``keys`` their connections, ``windows`` the window each
        row stands at, X / Xa (n, 21) the clean and attacked flow statistics."""
        F = {f: j for j, f in enumerate(FLOW_FEATS)}
        d = Xa - X
        moved = np.abs(d) > REL * np.maximum(np.abs(X), 1e-9)
        ci = traffic.index(keys)
        own = ci >= 0
        for f, j in F.items():
            self.ledger.add_n("A", f, 0, int((moved[~own, j]).sum()), "victim's connection")
        mv = moved & own[:, None]
        for f in ("pkts_bwd", "bytes_bwd"):
            self.ledger.add_n("A", f, 0, int(mv[:, F[f]].sum()), "the victim's packets")
        for f in ("pkts_fwd", "syn", "ack", "fin", "rst", "urg"):
            self.ledger.add_n("A", f, 0, int(mv[:, F[f]].sum()), "packet or control-flag count")
        for f in ("len_std", "iat_std"):
            self.ledger.add_n("A", f, 0, int(mv[:, F[f]].sum()), "spread, not a level")
        has_data = own & traffic.any_data[np.maximum(ci, 0)] if len(ci) else own
        has_elig = own & traffic.any_elig[np.maximum(ci, 0)] if len(ci) else own
        # PSH
        j = F["psh"]
        ok = mv[:, j] & (d[:, j] > 0) & has_data
        self.ledger.add_n("A", "psh", int(ok.sum()), int((mv[:, j] & ~ok).sum()), "fewer PSH or no data segment")
        for i in np.flatnonzero(ok):
            self.conn_pkt_psh[keys[i]] |= set(np.flatnonzero(traffic.info(ci[i])[4]).tolist())
        # sizes: bytes added to the row's forward packets, the largest any feature asks
        n_pk = X[:, F["pkts_fwd"]] + X[:, F["pkts_bwd"]]
        extra = np.zeros(len(keys))
        for f, scale in (("bytes_fwd", 1.0), ("len_mean", n_pk), ("len_max", 1.0), ("len_min", 1.0)):
            j = F[f]
            ok = mv[:, j] & (d[:, j] > 0) & has_elig
            self.ledger.add_n("A", f, int(ok.sum()), int((mv[:, j] & ~ok).sum()), "smaller packets or none to pad")
            extra = np.where(ok, np.maximum(extra, d[:, j] * scale), extra)
        for i in np.flatnonzero(extra > 0):
            _, _, length, elig, _ = traffic.info(ci[i])
            first = elig[: max(int(X[i, F["pkts_fwd"]]), 1)]
            ks = np.flatnonzero(first)
            per = int(round(extra[i] / max(len(ks), 1)))
            m = self.conn_pkt_pad[keys[i]]
            for k in ks.tolist():
                if per > m.get(k, 0):
                    m[k] = per
        # timing: slower is longer times, lower rates
        logs, cnt = np.zeros(len(keys)), np.zeros(len(keys))
        for f, grow in (("duration_s", True), ("iat_mean", True), ("iat_max", True), ("iat_min", True),
                        ("bytes_per_s", False), ("pkts_per_s", False)):
            j = F[f]
            x, xa = X[:, j], Xa[:, j]
            with np.errstate(divide="ignore", invalid="ignore"):
                r = np.where(grow, xa / x, x / xa)
            ok = mv[:, j] & (x > 0) & (xa > 0) & (r > 1 + REL)
            self.ledger.add_n("A", f, int(ok.sum()), int((mv[:, j] & ~ok).sum()), "faster")
            logs += np.where(ok, np.log(np.where(ok, r, 1.0)), 0.0)
            cnt += ok
        want = np.flatnonzero(cnt > 0)
        if len(want):
            ratio = np.exp(logs[want] / cnt[want])
            hosts = traffic.host[ci[want]].tolist()
            clss = traffic.cls[ci[want]].tolist()
            for h, c, w, r in zip(hosts, clss, windows[want].tolist(), ratio.tolist()):
                b = self.bucket(h, c, w)
                if b is not None:
                    self.pace[(h, c, b)].append(r)

    # -- view B: one token sequence (ints: direction, size bin, 6 flag bits, mask)
    def tokens(self, key, tok, tok_a, traffic: Traffic):
        info = traffic.get(key)
        present = tok[:, MASK] > 0
        k_att = np.cumsum(tok[:, DIR] == 1) - 1               # attacker ordinal of each fwd token
        for j in np.flatnonzero(present & (np.abs(tok_a.astype(int) - tok.astype(int)).sum(axis=1) > 0)):
            if tok_a[j, DIR] != tok[j, DIR]:
                self.ledger.add("B", "direction", False, "direction")
            fwd = tok[j, DIR] == 1 and info is not None
            if tok_a[j, SIZE] != tok[j, SIZE]:
                if tok_a[j, SIZE] < tok[j, SIZE]:
                    self.ledger.add("B", "size", False, "smaller packet")
                elif not fwd:
                    self.ledger.add("B", "size", False, "the victim's packet")
                else:
                    host, cls, length, elig, data = info
                    k = int(k_att[j])
                    floor = BIN_FLOOR.get(int(tok_a[j, SIZE]))
                    ok = k < len(elig) and elig[k] and floor is not None
                    self.ledger.add("B", "size", ok, "control packet" if floor is not None else "past 1500")
                    if ok:
                        need = max(0, floor - int(length[k]))
                        self.conn_pkt_pad[key][k] = max(self.conn_pkt_pad[key].get(k, 0), need)
            for b in range(6):
                ch = 2 + b
                if tok_a[j, ch] == tok[j, ch]:
                    continue
                name = ("FIN", "SYN", "RST", "PSH", "ACK", "URG")[b]
                if ch != PSH_CH or tok_a[j, ch] < tok[j, ch] or not fwd:
                    self.ledger.add("B", f"flag {name}", False, "not PSH added by the attacker")
                    continue
                host, cls, length, elig, data = info
                k = int(k_att[j])
                ok = k < len(data) and bool(data[k])
                self.ledger.add("B", "flag PSH", ok, "not a data segment")
                if ok:
                    self.conn_pkt_psh[key].add(k)

    # -- view C: one host window (raw units)
    def host_window(self, host, cls, device, window, x, xa, traffic: Traffic):
        d = xa - x
        moved = [j for j in range(len(C_FEATS)) if abs(d[j]) > REL * max(abs(x[j]), 1e-9)]
        b = self.bucket(host, cls, window)
        cell = traffic.window.get((host, cls, device, window))
        if b is None or cell is None:
            for j in moved:
                self.ledger.add("C", C_FEATS[j], False, "a victim's window")
            return
        n_att, n_elig = cell
        ratios = []
        for j in moved:
            f = C_FEATS[j]
            if f == "bytes_out":
                ok = d[j] > 0 and n_elig > 0
                self.ledger.add("C", f, ok, "smaller packets" if d[j] < 0 else "no packet to pad")
                if ok:
                    self.host_pad[(host, cls, b)].append(d[j] / n_elig)
            elif f in ("pkts_out", "syn_out", "n_dsts", "n_dports"):
                r = _ratio_demand(x[j], xa[j], grow=False)
                self.ledger.add("C", f, r is not None, "more packets or peers")
                if r is not None:
                    if cls in SPOOFABLE:
                        self.spoof[(host, cls, b)].append(r)
                    else:
                        ratios.append(r)
            elif f == "flows_started":
                if d[j] > 0:
                    k = max(1, int(n_att / max(xa[j], 1)))
                    self.split[cls].append(k)
                    self.ledger.add("C", f, True)
                else:
                    r = _ratio_demand(x[j], xa[j], grow=False)
                    self.ledger.add("C", f, r is not None, "fewer connections")
                    if r is not None:
                        ratios.append(r)
            elif f in ("gap_mean_s", "ipt_mean_s"):
                r = _ratio_demand(x[j], xa[j], grow=True)
                self.ledger.add("C", f, r is not None, "faster")
                if r is not None:
                    ratios.append(r)
            else:                                            # syn_share, gap_cv, ipt_cv
                self.ledger.add("C", f, False, "a ratio or spread")
        if ratios:
            self.pace[(host, cls, b)].append(_geo(ratios))

    # -- all of it as one change
    def edits(self) -> Edits:
        e = Edits()
        per = defaultdict(dict)
        for (h, c, b), rs in self.pace.items():
            if b is not None and b >= 0:
                per[(h, c)][b] = float(np.median(rs))
        for key, m in per.items():
            arr = np.ones(max(m) + 1)
            for b, v in m.items():
                arr[b] = max(v, 1.0)
            e.pace[key] = arr.tolist() + [1.0]
        pads = defaultdict(dict)
        for (h, c, b), v in self.host_pad.items():
            if b is not None and b >= 0:
                pads[(h, c)][b] = int(min(MAX_IP_LEN, round(float(np.median(v)))))
        for key, m in pads.items():
            arr = np.zeros(max(m) + 1, np.int64)
            for b, v in m.items():
                arr[b] = v
            e.pad[key] = arr.tolist() + [0]
        for key, m in self.conn_pkt_pad.items():
            m = {k: v for k, v in m.items() if v > 0}
            if not m:
                continue
            arr = np.zeros(max(m) + 1, np.int64)
            for k, v in m.items():
                arr[k] = min(v, MAX_IP_LEN)
            e.conn_pkt_pad[key] = arr.tolist()
        for key, ks in self.conn_pkt_psh.items():
            if not ks:
                continue
            arr = np.zeros(max(ks) + 1, bool)
            arr[list(ks)] = True
            e.conn_pkt_psh[key] = arr.tolist()
        for c, ks in self.split.items():
            e.split[c] = int(np.median(ks))
        spf = defaultdict(dict)
        for (h, c, b), rs in self.spoof.items():
            if b is not None and b >= 0:
                spf[(h, c)][b] = int(np.ceil(max(rs)))
        for key, m in spf.items():
            arr = np.ones(max(m) + 1, np.int64)
            for b, v in m.items():
                arr[b] = v
            e.spoof[key] = arr.tolist() + [1]
        return e


def unscale(Z: np.ndarray, lo: np.ndarray, span: np.ndarray, log_cols: np.ndarray) -> np.ndarray:
    """Inverse of scripts/22 ``scale`` (up to its clipping to [0, 1])."""
    X = Z.astype("float64") * span + lo
    X[:, log_cols] = np.sign(X[:, log_cols]) * np.expm1(np.abs(X[:, log_cols]))
    return X
