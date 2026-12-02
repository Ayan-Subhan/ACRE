"""Plan step 1 (docs/realizable-evasion-plan.md): why view B (the Transformer) still alerts.

Tier 2 (scripts/35) stalls on the same few windows of mirai-dos C2: in each, the Transformer
is above its rung 4 threshold. The Transformer reads, per flow, the first 32 packets as
(direction, size bin, TCP flags) tokens, cut to the packets seen by the window's end. It
reads no timing, so slowing moves it only through the cut.

This script takes one saved tier 2 edit (a run's best ``_x.npz``), rebuilds the exact
oracle at it (``Attack.sync``), and for every attack window where view B is over its
rung 4 threshold:

  1. lists the flow rows credited to the window, their Transformer score, their tokens up
     to the cut, and who sent each token (the attacker's own host or not);
  2. groups the rows by distinct (tokens, cut) pattern;
  3. per pattern, asks the real Transformer what the sender could do about it:
       - occlusion: the score with each token blanked (which tokens drive it; not an
         allowed edit, a diagnosis),
       - every single allowed edit: raise one of the attacker's own data packets to a
         higher size bin (padding, up to 1,500 bytes, so bin 8 at most), or set PSH on one
         of its own TCP data segments,
       - a greedy sequence of allowed edits, until the score is under the threshold or no
         edit lowers it.

Nothing is sent or rewritten here: the allowed-edit search is on tokens only, and step 2
of the plan realizes and verifies it on packets.

  python scripts/36_gotham_b_trace.py --run fold0_seed42_mirai-dos_C2_split0_rung5_sweep
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys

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
s33, c26, c29, f25 = s35.s33, s35.c26, s35.c29, s35.f25
from acre.attacks.realizable.gotham_realize import size_bin  # noqa: E402

PSH = 0x08
TCP = 6
MAX_BIN = size_bin(1500)                 # the largest bin padding can reach (8)
REPORT_DIR = os.path.join(f25.ROOT, "artifacts", "reports")


# ------------------------------------------------------------------ row metadata
_orig_device_rows = c26.device_rows


def _device_rows_with_meta(dev, f, s, seqz, wd, fold_id, cut):
    """c26.device_rows, plus each row's flow id, protocol and endpoints (rows are the
    snapshots, then the flows' final records, in that order)."""
    out = _orig_device_rows(dev, f, s, seqz, wd, fold_id, cut)
    ids = np.r_[np.asarray(s["flow_id"]) if len(s) else np.empty(0, np.int64), np.asarray(f["flow_id"])]
    meta = f.set_index("flow_id")[["meta_src", "meta_dst", "proto"]].reindex(ids)
    out["row_flow"] = ids.astype(np.int64)
    out["row_src"] = meta["meta_src"].to_numpy()
    out["row_dst"] = meta["meta_dst"].to_numpy()
    out["row_proto"] = meta["proto"].to_numpy()
    return out


c26.device_rows = _device_rows_with_meta


# ------------------------------------------------------------------ the Transformer
class Scorer:
    def __init__(self, model):
        self.model = model

    def __call__(self, toks: np.ndarray, cuts: np.ndarray) -> np.ndarray:
        X = c26.encode_cut(np.asarray(toks, np.uint8), np.asarray(cuts))
        return self.model.predict(X, batch_size=4096, verbose=0)[:, 1].astype(np.float64)


def fmt_tok(t, own: bool) -> str:
    d, b, fl = int(t[0]), int(t[1]), int(t[2])
    names = "".join(c for bit, c in ((0x02, "S"), (0x10, "A"), (0x08, "P"), (0x01, "F"), (0x04, "R"), (0x20, "U"))
                    if fl & bit)
    return f"{'>' if d == 1 else '<'}{b}{names or '-'}{'*' if own else ''}"


def allowed_edits(tok, cut, own_mask, proto):
    """Every single allowed token edit: (position, kind, new token)."""
    out = []
    for i in range(int(cut)):
        if not own_mask[i]:
            continue
        d, b, fl = (int(v) for v in tok[i])
        # carries data: a bin above 0, or PSH (bin 0 is 64 bytes or less, which still holds a
        # small payload: the C2 beacon's data packets are all bin 0 with PSH)
        data = b > 0 or bool(fl & PSH) or proto != TCP
        if data:                                        # padding can raise the bin
            for nb in range(b + 1, MAX_BIN + 1):
                t = tok.copy()
                t[i, 1] = nb
                out.append((i, f"bin {b}->{nb}", t))
        if proto == TCP and b > 0 and not (fl & PSH):   # a data segment (bin above 0) without PSH
            t = tok.copy()
            t[i, 2] = fl | PSH
            out.append((i, "set PSH", t))
    return out


def greedy(scorer, tok, cut, own_mask, proto, thr, max_steps=32):
    cur, s0 = tok.copy(), float(scorer(tok[None], [cut])[0])
    path, s = [], s0
    for _ in range(max_steps):
        if s < thr:
            break
        cand = allowed_edits(cur, cut, own_mask, proto)
        if not cand:
            break
        sc = scorer(np.stack([c[2] for c in cand]), np.full(len(cand), cut))
        k = int(np.argmin(sc))
        if sc[k] >= s - 1e-9:
            break
        cur, s = cand[k][2], float(sc[k])
        path.append(f"{cand[k][1]} at {cand[k][0]}")
    return s0, s, path, cur


# ------------------------------------------------------------------ main
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="fold0_seed42_mirai-dos_C2_split0_rung5_sweep",
                    help="a tier 2 v2 run tag; its best edit (_x.npz) is traced")
    ap.add_argument("--threads", type=int, default=4)
    args = ap.parse_args()
    s35.set_paths(s35.PCFG["out_dir"], "standard")
    meta = json.load(open(os.path.join(s35.OUT_DIR, args.run + ".json"), encoding="utf-8"))
    x = dict(np.load(os.path.join(s35.OUT_DIR, args.run + "_x.npz")))
    fold, seed, sc, cls, split = meta["fold"], meta["seed"], meta["scenario"], meta["class"], meta["split"]
    print(f"{args.run}: saved best {meta['best']['rung4']} alerting at rung 4, {meta['best']['rung5']} at rung 5",
          flush=True)

    clean, t0 = s33.Clean(), s33.load_t0()
    att = s35.Attack(clean, t0, fold, seed, sc, cls, split, args.threads)
    verdict, ctx, rb, z = att.sync(x)
    print(f"oracle now: rung3 {verdict['rung3']}, rung4 {verdict['rung4']}, rung5 {verdict['rung5']} of "
          f"{verdict['windows']} windows; view B over its rung 4 threshold in {verdict['view_B']}", flush=True)

    Wn = rb["W"]
    te = np.flatnonzero(((Wn.fold == fold) & Wn.active).to_numpy())
    T_ = Wn.iloc[te]
    unit = ((T_.y == 1) & (T_.scenario == sc) & (T_.label == cls)).to_numpy()
    nodes = te[unit]
    SB = np.asarray(att.R.scores(z)["B"], np.float64)
    thr = float(att.cals[1].thr)
    agg = att.R.chosen["B"]
    hotB = nodes[SB[nodes] > thr]
    print(f"view B window score = {agg} of its rows' scores; rung 4 threshold {thr:.6f}; "
          f"{len(hotB)} attack windows over it", flush=True)

    scorer = Scorer(att.tfm)
    hosts = att.hosts
    rows_out, patterns = [], {}
    for dev, d in rb["rows"].items():
        pr, pw = np.concatenate(d["pair_row"]), np.concatenate(d["pair_win"])
        sel = np.isin(pw, hotB)
        if not sel.any():
            continue
        for r, w in zip(pr[sel], pw[sel]):
            seq, cut = int(d["row_seq"][r]), int(d["row_cut"][r])
            if seq < 0:
                continue
            tok = np.asarray(d["seq_tok"][seq], np.uint8).copy()
            src, dst, proto = d["row_src"][r], d["row_dst"][r], int(d["row_proto"][r])
            src_own = s33.ip_int(str(src)) in hosts
            dst_own = s33.ip_int(str(dst)) in hosts
            own_mask = np.array([(src_own if tok[i, 0] == 1 else dst_own) for i in range(32)], bool)
            p = float(scorer(tok[None], [cut])[0])
            key = (tok[:cut].tobytes(), cut)
            rows_out.append({"device": dev, "window": int(w), "host": str(Wn.meta_host.iloc[w]),
                             "flow": int(d["row_flow"][r]), "src": str(src), "dst": str(dst), "proto": proto,
                             "cut": cut, "score": p, "over": p > thr, "pattern": key})
            pt = patterns.setdefault(key, {"tok": tok, "cut": cut, "own": own_mask, "proto": proto,
                                           "score": p, "rows": 0, "windows": set(), "src_own": src_own,
                                           "dst_own": dst_own, "pair": (str(src), str(dst))})
            pt["rows"] += 1
            pt["windows"].add(int(w))

    R = pd.DataFrame(rows_out)
    print(f"\n{len(R)} flow rows credited to those windows; {int(R.over.sum())} of them over the threshold "
          f"themselves; {len(patterns)} distinct (tokens, cut) patterns", flush=True)
    # per window: the rows over the threshold
    lines = []
    for w, g in R.groupby("window"):
        hot = g[g.over]
        lines.append(f"window {w} ({g.host.iloc[0]}): {len(g)} rows, {len(hot)} over; window B score "
                     f"{SB[w]:.6f}; hottest rows {sorted(hot.score.round(6).tolist(), reverse=True)[:5]}")
    print("\n".join(lines), flush=True)

    # per pattern over the threshold: occlusion, allowed single edits, greedy
    rep = []
    hot_pats = [(k, v) for k, v in patterns.items() if v["score"] > thr]
    hot_pats.sort(key=lambda kv: -len(kv[1]["windows"]))
    for k, pt in hot_pats:
        tok, cut, own, proto = pt["tok"], pt["cut"], pt["own"], pt["proto"]
        occ = []
        blank = np.stack([np.where(np.arange(32)[:, None] == i, 0, tok) for i in range(cut)]).astype(np.uint8)
        so = scorer(blank, np.full(cut, cut))
        occ = sorted(((float(pt["score"] - so[i]), i) for i in range(cut)), reverse=True)[:5]
        single = allowed_edits(tok, cut, own, proto)
        best_single = None
        if single:
            ss = scorer(np.stack([c[2] for c in single]), np.full(len(single), cut))
            j = int(np.argmin(ss))
            best_single = (single[j][1], single[j][0], float(ss[j]))
        s0, s1, path, _ = greedy(scorer, tok, cut, own, proto, thr)
        rep.append({"pattern": " ".join(fmt_tok(tok[i], own[i]) for i in range(cut)), "cut": cut,
                    "proto": proto, "flows src->dst": f"{pt['pair'][0]} -> {pt['pair'][1]}",
                    "sender own: src/dst": f"{pt['src_own']}/{pt['dst_own']}",
                    "rows": pt["rows"], "windows": len(pt["windows"]), "score": round(s0, 6),
                    "editable tokens": int(own[:cut].sum()),
                    "allowed single edits": len(single),
                    "best single edit": (f"{best_single[0]} at {best_single[1]} -> {best_single[2]:.6f}"
                                         if best_single else "none"),
                    "greedy": f"{s0:.6f} -> {s1:.6f} in {len(path)} edits" + (" (under threshold)" if s1 < thr else ""),
                    "greedy path": "; ".join(path),
                    "tokens that drive it (score drop when blanked)": ", ".join(f"{i}: {dv:+.4f}" for dv, i in occ)})
    P = pd.DataFrame(rep)
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 200)
    for _, r in P.iterrows():
        print("\n" + "\n".join(f"  {c}: {r[c]}" for c in P.columns), flush=True)

    os.makedirs(REPORT_DIR, exist_ok=True)
    out = os.path.join(REPORT_DIR, f"gotham_b_trace_{args.run}.md")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(f"# View B trace: {args.run}\n\n"
                 f"Plan step 1 (docs/realizable-evasion-plan.md). The oracle at the run's best edit: rung 4 "
                 f"{verdict['rung4']}, rung 5 {verdict['rung5']} of {verdict['windows']} windows; view B over its "
                 f"rung 4 threshold ({thr:.6f}, window score = {agg} of row scores) in {len(hotB)} windows.\n\n"
                 "Tokens: `>` the flow's initiator sent it, `<` the responder; the number is the size bin "
                 "(0 = 64 bytes or less, no data; padding reaches at most bin "
                 f"{MAX_BIN}); letters are TCP flags (S SYN, A ACK, P PSH, F FIN, R RST, U URG); `*` marks a packet "
                 "the attacker sends (its sender is an attacker host), the only ones it may change.\n\n"
                 "## Windows\n\n" + "\n".join(f"- {ln}" for ln in lines) + "\n\n"
                 "## Patterns over the threshold\n\n")
        for _, r in P.iterrows():
            fh.write("\n".join(f"- **{c}:** {r[c]}" for c in P.columns) + "\n\n")
    R.drop(columns=["pattern"]).to_csv(out[:-3] + "_rows.csv", index=False)
    print(f"\nwrote {out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
