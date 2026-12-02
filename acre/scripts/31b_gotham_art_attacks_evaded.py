"""How many ATTACKS the feature-space ART attacks of scripts/30 get past rungs 3, 4 and 5.

scripts/31 reports window recall. The realizable sweep (scripts/33) also counts attacks
evaded: an attack is every bot of one class in one scenario as a test fold sees it (31 in
all), and it is evaded when none of its windows alerts (for rung 4, neither an alert nor
'suspected evasion'). This applies the same count to scripts/31's verdicts, rebuilt with
its own Rules, overrides and apply, so the two can be compared.

Writes artifacts/reports/gotham_art_attacks_evaded.{csv,md}.
"""
from __future__ import annotations

import glob
import importlib.util
import os
import sys

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("art_rung45", os.path.join(HERE, "31_gotham_art_rung45.py"))
v31 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v31)
r1, r4, c26 = v31.r1, v31.r4, v31.c26


def main() -> int:
    W = pd.read_parquet(os.path.join(c26.OUT, "windows_rung1.parquet"),
                        columns=["y", "label", "fold", "late", "scenario"])
    rows = []
    for path in sorted(glob.glob(os.path.join(r4.VIEWS_DIR, "fold*_seed[0-9]*.npz"))):
        if not os.path.basename(path)[:-4].split("_seed")[1].isdigit():
            continue
        fold, seed = (int(s) for s in os.path.basename(path)[4:-4].split("_seed"))
        z = dict(np.load(path))
        R = v31.Rules(z, W, fold, seed)
        te = R.te
        test_mask = (W.fold == fold).to_numpy()
        T = W.iloc[te].reset_index(drop=True)
        att = (T.y == 1).to_numpy()
        key = T.loc[att, ["scenario", "label"]]

        def count(o, name, pattern):
            for rule in v31.RULES:
                hit = pd.Series(np.asarray(o[rule])[att] > 0, index=key.index)
                per = hit.groupby([key.scenario, key.label]).agg(["any", "sum", "size"])
                for (sc, lab), r in per.iterrows():
                    rows.append({"fold": fold, "seed": seed, "attack": name, "pattern": pattern, "rule": rule,
                                 "scenario": sc, "class": lab, "windows": int(r["size"]),
                                 "alerts": int(r["sum"]), "evaded": not r["any"]})

        count(R.predict(z), "clean", "-")
        for name, attack, eps_b, reading in v31.scenarios():
            ov = v31.overrides(fold, seed, attack, eps_b, reading)
            if ov is None:
                continue
            for p in v31.PATTERNS:
                if set(p) <= set(ov):
                    count(R.predict(v31.apply(z, ov, p, test_mask)), name, p)
        print(f"fold {fold} seed {seed}: done", flush=True)
    D = pd.DataFrame(rows)
    D.to_csv(os.path.join(r1.REPORTS, "gotham_art_attacks_evaded.csv"), index=False)

    # per (attack, pattern, rule): attacks evaded summed over folds, mean (and range) over seeds
    g = D.groupby(["attack", "pattern", "rule", "seed"]).agg(evaded=("evaded", "sum"), attacks=("evaded", "size"))
    g = g.reset_index().groupby(["attack", "pattern", "rule"]).agg(
        evaded_mean=("evaded", "mean"), evaded_max=("evaded", "max"), attacks=("attacks", "first")).reset_index()
    tab = g.pivot_table(index=["attack", "pattern"], columns="rule",
                        values=["evaded_mean", "evaded_max"], aggfunc="first")
    tab.columns = [f"{r} {'mean' if s == 'evaded_mean' else 'max'}" for s, r in tab.columns]
    tab = tab[[f"{r} {s}" for r in v31.RULES for s in ("mean", "max")]].reset_index()
    n = int(g.attacks.max())
    which = D[D.evaded].groupby(["attack", "pattern", "rule", "scenario", "class"]).agg(
        seeds=("seed", "nunique"), folds=("fold", lambda f: ",".join(map(str, sorted(set(f)))))).reset_index()
    md = ["# Gotham: attacks the feature-space ART attacks get past (scripts/31b)", "",
          f"An attack is every bot of one class in one scenario as a test fold sees it ({n} over the 4 folds); "
          "evaded = none of its windows alerts (rung 4: no alert and no 'suspected evasion'). Counts are summed "
          "over folds; 'mean' is the mean over the 3 seeds' models, 'max' the worst seed. A and C are attacked at "
          "eps 0.1 throughout; the name gives view B's eps and reading.", "",
          tab.to_markdown(index=False, floatfmt=".2f"), "",
          "## Which attacks were evaded", "", "Every (attack, pattern, rule) with an evaded attack, and by how many seeds' models:", "",
          which.to_markdown(index=False) if len(which) else "None.", ""]
    open(os.path.join(r1.REPORTS, "gotham_art_attacks_evaded.md"), "w", encoding="utf-8").write("\n".join(md))
    print("\n".join(md[:8]))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
