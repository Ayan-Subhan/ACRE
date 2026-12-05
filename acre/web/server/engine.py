"""The live detector behind the demo.

The backend is idle until a test case runs (it only sends a heartbeat, so the page knows it is
up). While a case runs, every tick it takes the case's next traffic minutes, runs the three real
view models on them (web/server/live.py: LightGBM on the flow rows, the Transformer on the
packet sequences, the GNN on the host graph), and the detector (src/acre/rung4.py, calibrated on
fold 0's training devices) decides every window from those scores.

Each case replays its own traffic: the clean extraction for cases 1 and 2, and for cases 3 to 5
the traffic re-extracted after the attack's packet edits (scripts/38_gotham_demo_cases.py saves
those inputs).
"""
from __future__ import annotations

import collections
import datetime as dt
import json
import math
import os
import threading
import time

import numpy as np

from .cases import CASES
from .live import ACRE, FOLD, SEED, FlowStore, GraphStore, Scorer

import sys
sys.path.insert(0, os.path.join(ACRE, "src"))
from acre.rung4 import Rung4, metrics  # noqa: E402

VIEWS = os.path.join(ACRE, "artifacts", "models", "gotham_views_firstplan", f"fold{FOLD}_seed{SEED}.npz")
DEMO = os.path.join(ACRE, "artifacts", "demo")
CASE_TICKS = 40             # a test case takes about this many ticks
TICK_PAIRS = 400_000        # flow rows per tick, at most (flood minutes are scored alone)
MAX_LINES = 12              # window lines per tick; the rest are counted
DECISION = ("pass", "alert", "evasion")
META = ("device", "scenario", "meta_host", "label")


def clock(minute: int) -> str:
    return dt.datetime.fromtimestamp(int(minute) * 60, dt.timezone.utc).strftime("%Y-%m-%d %H:%M")


class Stream:
    """Windows in time order, split into minutes, with where each window's model inputs live."""

    def __init__(self, cols: dict, flows: list[tuple[FlowStore, np.ndarray]], graph: GraphStore):
        order = np.lexsort((cols["meta_host"], cols["window"]))
        self.cols = {k: np.asarray(v)[order] for k, v in cols.items()}
        self.nodes = self.cols["node"]
        self.flows = [(s, np.asarray(m)[order]) for s, m in flows]
        self.graph = graph
        w = self.cols["window"]
        cuts = np.flatnonzero(np.diff(w)) + 1
        self.starts, self.ends = np.r_[0, cuts], np.r_[cuts, len(w)]
        self.n = len(w)
        pairs = np.zeros(self.n, np.int64)
        for s, m in self.flows:
            nd = self.nodes[m]
            pairs[m] = s.ptr[nd + 1] - s.ptr[nd]
        self.minute_pairs = np.add.reduceat(pairs, self.starts) if self.n else np.zeros(0, np.int64)

    @property
    def minutes(self) -> int:
        return len(self.starts)

    def span(self, i: int, j: int) -> slice:
        return slice(int(self.starts[i]), int(self.ends[j - 1]))


class Engine:
    def __init__(self, tick: float = 1.0):
        self.tick = tick
        self.lock = threading.Lock()
        self.S = Scorer()
        W = self.S.W
        z = dict(np.load(VIEWS))           # used only to fit rung 4's calibration, as offline
        self.R = Rung4(z, W, FOLD, SEED)
        self.cases, self.case_meta = {}, {}
        p = os.path.join(DEMO, "cases.json")
        meta = {r["case"]: r for r in json.load(open(p, encoding="utf-8"))} if os.path.exists(p) else {}
        for c in CASES:
            s = self._load_case(c["id"])
            if s is not None:
                self.cases[c["id"]] = s
                self.case_meta[c["id"]] = meta.get(c["id"], {})
        self.run = None
        self.results = {}
        self.history = collections.deque(maxlen=120)
        self.pending = []

    def _load_case(self, cid: int):
        f = os.path.join(DEMO, f"case_{cid}.npz")
        if not os.path.exists(f):
            return None
        d = dict(np.load(f))
        if "node" not in d:
            return None
        cols = {k: d[k] for k in (*META, "node", "window", "y", "unit", "rung4_oracle")}
        if str(d["source"]) == "clean":
            return Stream(cols, [(self.S.clean_flows, np.ones(len(d["node"]), bool))], self.S.clean_graph)
        x = dict(np.load(os.path.join(DEMO, f"case_{cid}_inputs.npz")))
        n = int(x["n_nodes"])
        store = FlowStore(x["XA"], x["row_seq"], x["row_cut"], x["seq_tok"], x["pair_row"], x["pair_node"], n)
        graph = GraphStore(x["X_raw"], {r: x[f"edges_{r}"] for r in ("talk", "same", "prev")}, n)
        changed = np.isin(cols["device"], x["changed_devices"])
        # windows of untouched devices keep the clean extraction's rows
        return Stream(cols, [(store, changed), (self.S.clean_flows, ~changed)], graph)

    # -- control
    def case_list(self) -> list:
        out = []
        for c in CASES:
            m = self.case_meta.get(c["id"], {})
            out.append({**c, "available": c["id"] in self.cases, "windows": m.get("windows"),
                        "minutes": m.get("minutes"), "result": self.results.get(c["id"])})
        return out

    def start_case(self, cid: int) -> dict:
        with self.lock:
            if self.run is not None:
                raise RuntimeError("busy")
            if cid not in self.cases:
                raise KeyError(cid)
            src = self.cases[cid]
            name = next(c["name"] for c in CASES if c["id"] == cid)
            self.run = {"id": cid, "name": name, "src": src, "pos": 0,
                        "k": max(1, math.ceil(src.minutes / CASE_TICKS)),
                        "out": np.full(src.n, -1, "int8"), "t0": time.time(),
                        "model_seconds": 0.0, "flows": 0, "sequences": 0}
            msg = {"type": "case_start", "case": cid, "name": name, "minutes": src.minutes,
                   "windows": src.n, "at": time.time()}
            self.pending.append(msg)
            return msg

    def state(self) -> dict:
        r = self.run
        return {"mode": "case" if r else "idle", "case": r["id"] if r else None,
                "progress": (r["pos"] / r["src"].minutes) if r else None,
                "tick_seconds": self.tick, "results": self.results,
                "models": {"fold": FOLD, "seed": SEED, "load_seconds": round(self.S.load_seconds, 1)}}

    # -- one tick
    def _plan(self):
        """What the next tick scores: (stream, slice, minutes, run)."""
        r = self.run
        src = r["src"]
        i = r["pos"]
        j, pairs = i, 0
        while j < src.minutes and j - i < r["k"] and (j == i or pairs + src.minute_pairs[j] <= TICK_PAIRS):
            pairs += src.minute_pairs[j]
            j += 1
        r["pos"] = j
        return src, src.span(i, j), j - i, r

    def step(self) -> list:
        with self.lock:
            msgs, self.pending = self.pending, []
            if self.run is None:              # idle: no traffic, no model runs
                self.history.extend(msgs)
                return msgs + [{"type": "idle", "at": time.time()}]
            src, sl, n_min, r = self._plan()
        nodes = src.nodes[sl]
        flows = [(s, m[sl]) for s, m in src.flows]
        z, st = self.S.score(nodes, flows, src.graph)
        s = self.R.scores(z)
        out, pA, pB, pC = self.R.decide_scores(s["A"], s["B"], s["C"])
        lines, more = self._lines(src, sl, out, pA, pB, pC)
        tick = {"type": "tick", "mode": "case", "at": time.time(),
                "clock": clock(src.cols["window"][sl.start]), "minutes": n_min,
                "windows": int(len(out)), "counts": self._counts(out), "lines": lines, "more": more,
                "models": st}
        with self.lock:
            if r is self.run:
                r["out"][sl] = out
                r["model_seconds"] += st["seconds"]
                r["flows"] += st["flows"]
                r["sequences"] += st["sequences"]
                done = r["out"][: sl.stop] >= 0
                m = metrics(src.cols["y"][: sl.stop][done], r["out"][: sl.stop][done])
                tick.update(case=r["id"], progress=r["pos"] / src.minutes,
                            tally={k: m[k] for k in ("tp", "fp", "tn", "fn")})
                msgs.append(tick)
                if r["pos"] >= src.minutes:
                    res = self._result(r)
                    self.results[r["id"]] = res
                    self.run = None
                    msgs.append({"type": "case_end", "case": res["case"], "result": res, "at": time.time()})
            self.history.extend(msgs)
        return msgs

    def _lines(self, src: Stream, sl: slice, out, pA, pB, pC):
        """One line per flagged window, and per missed attack window."""
        y = src.cols["y"][sl]
        show = (out > 0) | (y == 1)
        idx = np.flatnonzero(show)
        idx = idx[np.argsort(out[idx] == 0, kind="stable")]       # flagged first, then missed attacks
        lines = []
        for i in idx[:MAX_LINES]:
            row = sl.start + i
            lines.append({"decision": DECISION[int(out[i])], "host": str(src.cols["meta_host"][row]),
                          "device": str(src.cols["device"][row]).replace("iotsim-", ""),
                          "truth": str(src.cols["label"][row]), "attack": bool(y[i] == 1),
                          "p": [float(pA[i]), float(pB[i]), float(pC[i])]})
        return lines, max(0, len(idx) - MAX_LINES)

    @staticmethod
    def _counts(out) -> dict:
        return {"pass": int((out == 0).sum()), "alert": int((out == 1).sum()), "evasion": int((out == 2).sum())}

    def _result(self, r) -> dict:
        src, out = r["src"], r["out"]
        m = metrics(src.cols["y"], out)
        unit = src.cols["unit"].astype(bool)
        diff = int((out != src.cols["rung4_oracle"]).sum())
        return {"case": r["id"], "name": r["name"], "accuracy": m["accuracy"], "recall": m["recall"],
                "fpr": m["fpr"], "tp": m["tp"], "fp": m["fp"], "tn": m["tn"], "fn": m["fn"],
                "windows": m["n"], "attack_windows": int(src.cols["y"].sum()),
                "outcomes": {"pass": m["outcomes"]["pass"], "alert": m["outcomes"]["alert"],
                             "evasion": m["outcomes"]["suspected evasion"]},
                "unit_windows": int(unit.sum()), "unit_detected": int((out[unit] > 0).sum()),
                "unit_label": "C2 windows" if r["id"] in (4, 5) else "attack windows",
                "matches_offline": diff == 0, "offline_differences": diff,
                "model_seconds": round(r["model_seconds"], 1), "flows_scored": r["flows"],
                "sequences_scored": r["sequences"], "seconds": round(time.time() - r["t0"], 1),
                "finished_at": time.time()}
