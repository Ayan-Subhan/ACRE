"""Ladder rung 4 on Gotham: the three causal views, fused by conformal p-values.

Rung 3 to rung 4 changes the fusion rule from a learned one to a fixed, calibrated
one. The view models and their window-level outputs are exactly those of
scripts/26 (causal per-flow views A and B, window view C); nothing is retrained.

  1. SCORE. Each view gives one number per window. For the flow views that is the
     maximum or the mean of the host's flow scores, whichever separates validation
     attacks from benign windows better, chosen on a half of the validation benign
     windows that is then set aside.
  2. P-VALUE. On the other half, the calibration windows, each view's benign scores
     are ranked. A test window's p-value in a view is the share of calibration
     windows scoring at least as high: p = (1 + #{cal >= s}) / (n + 1). It needs no
     attack data and no assumption about the score's scale, which is what makes a
     tree margin, a CNN softmax and an MLP softmax comparable.
  3. RULE. A view flags a window when its p-value is at or below alpha / 3, so by
     the union bound the three together flag a benign window at most alpha = 1% of
     the time, IF the calibration windows are exchangeable with the test windows.
     Three outcomes, as in plan section 5:
        pass               no view flags
        suspected evasion  the expensive view C flags while the cheap view A passes
        alert              any other flagged pattern
  4. CHECK. The achieved false-alarm rate on held-out devices is reported against
     the 1% it was calibrated to. The test devices contributed no calibration
     windows, so this is exactly the transfer that plan section 5.1 found to fail for
     unsupervised scores, measured here for the supervised view scores.

Two calibrations are compared:
  pooled   one calibration set, all training devices
  group    one per overlap group (devices whose benign traffic shares at least 20% of
           its mass, plan section 5.1); a test device is ranked against the training
           devices of its own group, and falls back to the pooled set when its group
           has fewer than 3/alpha - 1 = 299 calibration windows, the fewest for
           which a p-value of alpha / 3 is attainable

The probe of rung 3 is repeated on view scores, and here it has a second use: when
one view of an attack is made to look benign, the rule should not only still catch
the window, it should say 'suspected evasion'.

Writes artifacts/reports/gotham_rung4.{json,md}.
"""
from __future__ import annotations

import glob
import importlib.util
import json
import os
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("rung3_causal", os.path.join(HERE, "26_gotham_rung3_causal.py"))
c26 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(c26)
f25, r1 = c26.f25, c26.r1

ALPHA = r1.BUDGET
PER_VIEW = ALPHA / 3
MIN_CAL = int(np.ceil(1 / PER_VIEW)) - 1          # 299: fewest windows for p <= alpha/3
TAU = 0.20
OVERLAP_FEATS = ["pkts_out", "bytes_out", "syn_out", "flows_started", "n_dsts", "n_dports",
                 "syn_share", "gap_mean_s", "gap_cv"]
OUTCOMES = ("pass", "alert", "suspected evasion")
# every family, read from the one folder that holds all view outputs (scripts/29 merge)
FAMS = {**f25.FIRST_PLAN, **f25.FAMILIES}
MAIN = ("first", "plan", "network")                 # families reported in full
VIEWS_DIR = f25.FIRSTPLAN_DIR


def overlap_groups(W: pd.DataFrame) -> dict:
    """device -> group id: connected components of benign-traffic overlap at TAU."""
    ben = W[W["label"] == "Benign"]
    dist = {d: g[OVERLAP_FEATS].groupby(OVERLAP_FEATS, dropna=False).size() / len(g)
            for d, g in ben.groupby("device")}
    devs = sorted(dist)
    parent = {d: d for d in devs}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for i, a in enumerate(devs):
        for b in devs[i + 1:]:
            x, y = dist[a].align(dist[b], fill_value=0.0)
            if np.minimum(x.to_numpy(), y.to_numpy()).sum() >= TAU:
                parent[find(a)] = find(b)
    roots = sorted({find(d) for d in devs})
    return {d: roots.index(find(d)) for d in devs}


def p_values(cal: np.ndarray, s: np.ndarray) -> np.ndarray:
    """Conformal p-value of each score against benign calibration scores."""
    cal = np.sort(cal)
    n_ge = len(cal) - np.searchsorted(cal, s, side="left")
    return (1.0 + n_ge) / (len(cal) + 1.0)


def decide(pA, pB, pC) -> np.ndarray:
    """0 pass, 1 alert, 2 suspected evasion."""
    fA, fB, fC = pA <= PER_VIEW, pB <= PER_VIEW, pC <= PER_VIEW
    out = np.zeros(len(pA), dtype="int8")
    out[fA | fB | fC] = 1
    out[fC & ~fA] = 2
    return out


def main() -> int:
    W = pd.read_parquet(os.path.join(c26.OUT, "windows_rung1.parquet"),
                        columns=["device", "y", "label", "fold", "late"] + OVERLAP_FEATS)
    y_all, lab_all = W["y"].to_numpy("int64"), W["label"].to_numpy()
    group = W["device"].map(overlap_groups(W)).to_numpy()
    n_groups = int(group.max()) + 1
    sizes = pd.Series(group).groupby(W["device"].to_numpy()).first().value_counts().sort_index()
    print(f"{n_groups} overlap groups at tau {TAU}; devices per group: {sizes.to_dict()}")

    res = {fam: [] for fam in FAMS}
    for path in sorted(glob.glob(os.path.join(VIEWS_DIR, "fold*_seed[0-9]*.npz"))):
        if not os.path.basename(path)[:-4].split("_seed")[1].isdigit():
            continue                                   # a single view's partial output
        fold, seed = (int(s) for s in os.path.basename(path)[4:-4].split("_seed"))
        z = dict(np.load(path))
        va = ((W.fold != fold) & W.late).to_numpy()
        te = np.flatnonzero((W.fold == fold).to_numpy())
        rng = np.random.default_rng(7000 + 10 * fold + seed)
        vb = np.flatnonzero(va & (y_all == 0))
        rng.shuffle(vb)
        sel, cal = vb[: len(vb) // 2], vb[len(vb) // 2:]
        vatt = np.flatnonzero(va & (y_all == 1))
        yte, lte, gte = y_all[te], lab_all[te], group[te]
        att, ben = np.flatnonzero(yte == 1), np.flatnonzero(yte == 0)

        for fam, (a_key, c_key) in FAMS.items():
            score, chosen = {}, {}
            for v, key in (("A", a_key), ("B", f25.B_KEY.get(fam, "b"))):
                best = None
                for agg in ("max", "mean"):
                    # a window with no verdict from this view scores below every real
                    # score (they are probabilities), so its p-value is 1: no evidence
                    s = np.nan_to_num(z[f"{key}_{agg}"], nan=-1.0)
                    auc = roc_auc_score(np.r_[np.ones(len(vatt)), np.zeros(len(sel))],
                                        np.r_[s[vatt], s[sel]])
                    if best is None or auc > best[0]:
                        best = (auc, agg, s)
                chosen[v], score[v] = best[1], best[2]
            score["C"] = z[c_key].astype("float64")

            rec = {"fold": fold, "seed": seed, "chosen": chosen, "n_cal": int(len(cal))}
            for mode in ("pooled", "group"):
                P = {}
                fallback = 0
                for v in ("A", "B", "C"):
                    s = score[v]
                    p = p_values(s[cal], s[te])
                    if mode == "group":
                        for g in range(n_groups):
                            cg = cal[group[cal] == g]
                            tg = gte == g
                            if not tg.any():
                                continue
                            if len(cg) >= MIN_CAL:
                                p[tg] = p_values(s[cg], s[te][tg])
                            elif v == "A":
                                fallback += int(tg.sum())
                    P[v] = p
                out = decide(P["A"], P["B"], P["C"])
                m = {"metrics": r1.summarise(yte, (out > 0).astype(int), lte),
                     "fallback_windows": fallback,
                     "flag_rate_benign": {v: float((P[v][ben] <= PER_VIEW).mean()) for v in "ABC"},
                     "outcomes": {"benign": [float((out[ben] == k).mean()) for k in range(3)],
                                  "attack": [float((out[att] == k).mean()) for k in range(3)]},
                     "probe": {}}
                prng = np.random.default_rng(1000 * fold + seed)
                for name in ("A", "B", "AB", "C"):
                    donor = prng.choice(ben, size=len(att))
                    Ps = {v: P[v][att].copy() for v in "ABC"}
                    for v in name:
                        # the attack window shows this view's benign-looking score, ranked
                        # against the attack window's own calibration set
                        s = score[v]
                        fake = s[te][donor]
                        p = p_values(s[cal], fake)
                        if mode == "group":
                            for g in range(n_groups):
                                cg = cal[group[cal] == g]
                                tg = gte[att] == g
                                if tg.any() and len(cg) >= MIN_CAL:
                                    p[tg] = p_values(s[cg], fake[tg])
                        Ps[v] = p
                    o = decide(Ps["A"], Ps["B"], Ps["C"])
                    m["probe"][name] = {"outcomes": [float((o == k).mean()) for k in range(3)],
                                        **{a: float((o[lte[att] == a] > 0).mean()) for a in r1.ATTACKS}}
                rec[mode] = m
            res[fam].append(rec)

    rung3 = json.load(open(os.path.join(r1.REPORTS, "gotham_rung3_causal.json"), encoding="utf-8"))
    rung3.update(json.load(open(os.path.join(r1.REPORTS, "gotham_rung3_firstplan.json"), encoding="utf-8")))

    def pooled(runs, get):
        seeds = sorted({r["seed"] for r in runs})
        out = []
        for s in seeds:
            c = {k: sum(get(r)[k] for r in runs if r["seed"] == s) for k in ("tp", "fp", "fn", "tn")}
            rc, fp = c["tp"] / (c["tp"] + c["fn"]), c["fp"] / (c["fp"] + c["tn"])
            out.append((100 * (rc + 1 - fp) / 2, 100 * rc, 100 * fp))
        a = np.array(out)
        folds = sorted({r["fold"] for r in runs})
        by = [100 * np.mean([get(r)["balanced_accuracy"] for r in runs if r["fold"] == f]) for f in folds]
        fp = [100 * np.mean([get(r)["fpr"] for r in runs if r["fold"] == f]) for f in folds]
        return {"balanced_accuracy": a[:, 0].mean(), "recall": a[:, 1].mean(), "fpr": a[:, 2].mean(),
                "worst_fold": min(by), "sd_over_seeds": a[:, 0].std(),
                "fpr_per_fold": " / ".join(f"{x:.2f}" for x in fp)}

    md = ["# Gotham, ladder rung 4: causal views fused by conformal p-values", "",
          f"View outputs from scripts/29 (the first plan's models) and scripts/26 (the earlier stand-ins). Each view flags at p <= alpha/3 with "
          f"alpha = {100*ALPHA:.0f}%, so the budget is the same 1% as every earlier rung, here as a "
          "guarantee under exchangeability instead of a threshold fitted on validation rows. "
          "Percentages on held-out devices, 4 folds, 3 seeds.", "",
          "## One model swapped at a time", "",
          "From the stand-ins to the first plan's models, one view per row, pooled calibration:", ""]
    chain = []
    for fam in f25.SWAP_CHAIN:
        p3 = pooled(rung3[fam], lambda r: r["meta"])
        p4 = pooled(res[fam], lambda r: r["pooled"]["metrics"])
        chain.append({"models": f25.FAMILY_TITLES[fam], "rung 3 bal. acc.": p3["balanced_accuracy"],
                      "rung 3 FPR": p3["fpr"], "rung 4 bal. acc.": p4["balanced_accuracy"],
                      "rung 4 recall": p4["recall"], "rung 4 FPR": p4["fpr"],
                      "rung 4 worst fold": p4["worst_fold"], "rung 4 FPR per fold": p4["fpr_per_fold"]})
    md += [pd.DataFrame(chain).round(2).to_markdown(index=False), ""]
    for fam in MAIN:
        runs = res[fam]
        md += [f"## Family '{fam}': {f25.FAMILY_TITLES[fam]}", "",
               "Pooled over the four folds, mean over seeds. The last column is the achieved "
               "false-alarm rate per fold, which is the check on the guarantee:", ""]
        rows = [{"fusion": "rung 3, learned (causal)", **pooled(rung3[fam], lambda r: r["meta"])},
                {"fusion": "rung 4, conformal, pooled calibration", **pooled(runs, lambda r: r["pooled"]["metrics"])},
                {"fusion": "rung 4, conformal, overlap-group calibration", **pooled(runs, lambda r: r["group"]["metrics"])}]
        md += [pd.DataFrame(rows).round(2).to_markdown(index=False), ""]
        for mode in ("pooled", "group"):
            md += [f"### {mode} calibration", "",
                   "Share of benign test windows each view flags on its own (target "
                   f"{100*PER_VIEW:.2f}% each):", "",
                   pd.DataFrame([{f"view {v}": 100 * np.mean([r[mode]["flag_rate_benign"][v] for r in runs])
                                  for v in "ABC"}]).round(2).to_markdown(index=False), "",
                   "Recall per attack class (mean over folds and seeds, and the worst fold):", ""]
            folds = sorted({r["fold"] for r in runs})
            pc = []
            for a in r1.ATTACKS:
                v = [100 * np.nanmean([r[mode]["metrics"][f"recall_{a}"] for r in runs if r["fold"] == f])
                     for f in folds]
                pc.append({"class": a, "mean": np.mean(v), "worst fold": min(v)})
            md += [pd.DataFrame(pc).round(2).to_markdown(index=False), "",
                   "Outcomes, as a share of the windows in each row. The probe rows are attack "
                   "windows with one view's score replaced by a benign window's (an upper bound "
                   "on a view-limited attacker, not a realizable attack):", ""]
            oc = []
            for title, get in (("benign windows", lambda r: r[mode]["outcomes"]["benign"]),
                               ("attack windows", lambda r: r[mode]["outcomes"]["attack"]),
                               ("attack, view A faked", lambda r: r[mode]["probe"]["A"]["outcomes"]),
                               ("attack, view B faked", lambda r: r[mode]["probe"]["B"]["outcomes"]),
                               ("attack, views A and B faked", lambda r: r[mode]["probe"]["AB"]["outcomes"]),
                               ("attack, view C faked", lambda r: r[mode]["probe"]["C"]["outcomes"])):
                o = 100 * np.mean([get(r) for r in runs], axis=0)
                oc.append({"windows": title, **{k: o[i] for i, k in enumerate(OUTCOMES)},
                           "detected": o[1] + o[2]})
            md += [pd.DataFrame(oc).round(2).to_markdown(index=False), ""]
            if mode == "group":
                fb = np.mean([r["group"]["fallback_windows"] / max(1, len(np.flatnonzero((W.fold == r["fold"]).to_numpy())))
                              for r in runs])
                md += [f"Test windows whose group had fewer than {MIN_CAL} calibration windows and "
                       f"fell back to the pooled set: {100*fb:.1f}%.", ""]
        ch = pd.DataFrame([r["chosen"] for r in runs])
        md += ["Score chosen per flow view (count over folds and seeds): "
               + ", ".join(f"view {v}: {ch[v].value_counts().to_dict()}" for v in ("A", "B")) + ".", ""]
    json.dump(res, open(os.path.join(r1.REPORTS, "gotham_rung4.json"), "w", encoding="utf-8"), indent=1)
    open(os.path.join(r1.REPORTS, "gotham_rung4.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
