"""Chart data for the demo's dashboard, read from the saved reports (artifacts/reports) and the
demo cases. Rates are pooled over the four held-out folds for each seed, then averaged over the
three seeds, as the reports do."""
from __future__ import annotations

import json
import os
from collections import defaultdict

import numpy as np
import pandas as pd

from .engine import ACRE, DEMO

REPORTS = os.path.join(ACRE, "artifacts", "reports")
SWEEP = os.path.join(ACRE, "artifacts", "adversarial_gotham_real")
CLASSES = ("Recon", "C2", "BruteForce", "DDoS", "ToolTransfer")
CLASS_NAMES = {"Recon": "Scanning", "C2": "Command and control", "BruteForce": "Password guessing",
               "DDoS": "Flooding", "ToolTransfer": "Malware download"}


def _load(name):
    with open(os.path.join(REPORTS, name), encoding="utf-8") as fh:
        return json.load(fh)


def pooled(runs, get) -> dict:
    """Per seed, sum tp/fp/fn/tn over folds; then average the rates over seeds."""
    by = defaultdict(lambda: np.zeros(4))
    for r in runs:
        m = get(r)
        by[r["seed"]] += [m["tp"], m["fp"], m["fn"], m["tn"]]
    out = defaultdict(list)
    for tp, fp, fn, tn in by.values():
        rec, fpr = tp / (tp + fn), fp / (fp + tn)
        out["balanced_accuracy"].append(100 * (rec + 1 - fpr) / 2)
        out["recall"].append(100 * rec)
        out["fpr"].append(100 * fpr)
        out["accuracy"].append(100 * (tp + tn) / (tp + fp + fn + tn))
    return {k: round(float(np.mean(v)), 2) for k, v in out.items()}


def models() -> list:
    """Each view model alone (at its own 1% threshold) and the three together (the detector)."""
    r3 = _load("gotham_rung3_firstplan.json")["first"]
    r4 = _load("gotham_rung4.json")["first"]
    return [
        {"model": "LightGBM alone", "what": "flow statistics", "together": False, **pooled(r3, lambda r: r["view_A"])},
        {"model": "Transformer alone", "what": "packet order", "together": False, **pooled(r3, lambda r: r["view_B"])},
        {"model": "GNN alone", "what": "who talks to whom", "together": False, **pooled(r3, lambda r: r["view_C"])},
        {"model": "All three (the detector)", "what": "calibrated and combined", "together": True,
         **pooled(r4, lambda r: r["pooled"]["metrics"])},
    ]


def outcomes() -> list:
    runs = _load("gotham_rung4.json")["first"]
    rows = []
    for kind, label in (("benign", "Normal windows"), ("attack", "Attack windows")):
        v = np.mean([r["pooled"]["outcomes"][kind] for r in runs], axis=0) * 100
        rows.append({"group": label, "pass": round(float(v[0]), 2), "alert": round(float(v[1]), 2),
                     "evasion": round(float(v[2]), 2)})
    return rows


def by_class() -> list:
    runs = _load("gotham_rung4.json")["first"]
    out = []
    for c in CLASSES:
        v = [r["pooled"]["metrics"].get(f"recall_{c}") for r in runs]
        v = [x for x in v if x is not None]
        out.append({"class": CLASS_NAMES[c], "recall": round(100 * float(np.mean(v)), 2)})
    return out


def sweep_cells() -> list:
    return _load("gotham_realizable.json")


def _sweep_recall(cells, tag, rule):
    tp = n = 0
    for c in cells:
        if c["tag"] != tag:
            continue
        for run in c["runs"].values():
            tp += run[rule]["tp"]
            n += run["n_attack"]
    return 100 * tp / n if n else None


def slowdown() -> list:
    cells = sweep_cells()
    rows = []
    for slow in (1, 2, 5, 10, 20):
        tag = f"pad0_slow{slow}_split0"
        rows.append({"slow": f"{slow}x", "recall": round(_sweep_recall(cells, tag, "rung4"), 2)})
    return rows


def under_attack() -> list:
    """The detector's recall on the attacked windows, before and after each attack."""
    art = _load("gotham_art_rung45.json")["runs"]
    key = "pgd|B eps 0.1|feature"
    n = sum(r["n_attack"] for r in art)
    art_before = 100 * sum(r["clean"]["rung4"]["tp"] for r in art) / n
    art_after = 100 * sum(r["attacks"][key]["ABC"]["rung4"]["tp"] for r in art) / n
    cells = sweep_cells()
    tags = {c["tag"] for c in cells}
    worst = min(tags, key=lambda t: _sweep_recall(cells, t, "rung4"))
    pgd = [r for r in _load("gotham_pkt_pgd_v2.json") if r["rung"] == "rung4"]
    units = defaultdict(lambda: {"before": None, "after": 1.0})
    for r in pgd:                     # per attack: its clean share, and its best edit's share
        u = units[(r["fold"], r["scenario"], r["class"])]
        if r["clean alerting"] is not None:
            u["before"] = r["clean alerting"] / r["windows"]
        if r["alerting at best"] is not None:
            u["after"] = min(u["after"], r["alerting at best"] / r["windows"])
    units = [u for u in units.values() if u["before"] is not None]
    rows = [{"attack": "Feature edits", "note": "not sendable as real packets",
             "before": round(art_before, 2), "after": round(art_after, 2), "evaded": False},
            {"attack": "Black-box packet changes", "note": "worst of 17 settings",
             "before": round(_sweep_recall(cells, "pad0_slow1_split0", "rung4"), 2),
             "after": round(_sweep_recall(cells, worst, "rung4"), 2), "evaded": False},
            {"attack": "White-box packet edits", "note": f"average over {len(units)} hardest attacks",
             "before": round(100 * float(np.mean([u["before"] for u in units])), 2),
             "after": round(100 * float(np.mean([u["after"] for u in units])), 2), "evaded": False}]
    cases = _demo_cases()
    if 4 in cases and 5 in cases:
        c4, c5 = cases[4], cases[5]
        merlin = [r for r in pgd if r["fold"] == 0 and r["scenario"] == "merlin" and r["class"] == "C2"
                  and r["split"] == 0]
        before = 100 * merlin[0]["clean alerting"] / merlin[0]["windows"] if merlin else None
        rows.append({"attack": "C2 with cover traffic", "note": "one C2 attack, fold 0",
                     "before": round(before, 2) if before is not None else None,
                     "after": round(100 * c5["rung4_unit_detected"] / c5["unit_windows"], 2), "evaded": True})
    return rows


def _demo_cases() -> dict:
    p = os.path.join(DEMO, "cases.json")
    if not os.path.exists(p):
        return {}
    return {r["case"]: r for r in json.load(open(p, encoding="utf-8"))}


def evasions() -> dict:
    out = pd.read_csv(os.path.join(SWEEP, "attack_outcomes.csv"))
    units = out.groupby(["fold", "scenario", "class"]).ngroups
    r4 = out[out.rule == "rung4"]
    sweep_evaded = int(r4[r4.missed >= r4.windows].groupby(["fold", "scenario", "class"]).ngroups)
    pgd = _load("gotham_pkt_pgd_v2.json")
    t2_units = {(r["fold"], r["scenario"], r["class"]) for r in pgd}
    t2_evaded = {(r["fold"], r["scenario"], r["class"]) for r in pgd if r["evaded"]}
    return {"attacks": int(units), "sweep_settings": int(out.setting.nunique()),
            "sweep_evaded": sweep_evaded, "tier2_attacks": len(t2_units), "tier2_evaded": len(t2_evaded),
            "cover_evaded": 2}


def build() -> dict:
    return {"models": models(), "outcomes": outcomes(), "by_class": by_class(),
            "slowdown": slowdown(), "under_attack": under_attack(), "evasions": evasions(),
            "headline": pooled(_load("gotham_rung4.json")["first"], lambda r: r["pooled"]["metrics"])}
