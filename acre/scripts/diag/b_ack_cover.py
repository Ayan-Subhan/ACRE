"""Token-level tests of two edits beyond L1 on fold 0 mirai-dos C2 (seed 42's Transformer):

1. Own-stack control: the bot and the C2 server are both the attacker's, so it can fold its
   ACKs into its data (delayed / piggybacked ACKs). The C2 connection is rebuilt without bare
   ACKs, the handshake's third ACK riding on the first data packet, and scored at every cut,
   with every padding of the data packets.
2. Cover flows: the view B window score is the mean over the window's flow rows. The real
   Transformer scores of benign flow rows (seed 42, the fold's test devices) say how many
   benign-looking rows would dilute the C2 flow under the threshold.
"""
import importlib.util, itertools, os, sys
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "src")]


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "scripts", file))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


s33 = _load("gotham_realizable", "33_gotham_realizable.py")
c26, c29 = s33.c26, s33.c29
tfm = c29.build_transformer()
tfm.load_weights(os.path.join(c29.VIEWS_DIR, "fold0_seed42") + "_b_transformer.weights.h5")
THR = 0.068885

S, A, P, Fn = 0x02, 0x10, 0x08, 0x01
F, B = 1, 0


def score(toks, cuts):
    X = c26.encode_cut(np.asarray(toks, np.uint8), np.asarray(cuts))
    return tfm.predict(X, batch_size=8192, verbose=0)[:, 1]


def seq(tokens):
    t = np.zeros((32, 3), np.uint8)
    t[:len(tokens)] = np.array(tokens, np.uint8)
    return t


print("== 1. own-stack control: no bare ACKs")
# the observed exchange: bot data, server ACK, bot data, server ACK, bot data, server ACK, server data, bot ACK...
# folded: the handshake's ACK rides on the first data packet, each side's ACK rides on its next data
variants = {
    "handshake + ACK-folded data, 4 messages": [(F, 0, S), (B, 0, S | A), (F, 0, A | P), (F, 0, A | P), (F, 0, A | P), (B, 0, A | P)],
    "same, server answers each message": [(F, 0, S), (B, 0, S | A), (F, 0, A | P), (B, 0, A | P), (F, 0, A | P), (B, 0, A | P),
                                          (F, 0, A | P), (B, 0, A | P)],
    "same, with the handshake's third ACK kept": [(F, 0, S), (B, 0, S | A), (F, 0, A), (F, 0, A | P), (B, 0, A | P), (F, 0, A | P),
                                                  (B, 0, A | P)],
}
for name, toks in variants.items():
    t0 = seq(toks)
    n = len(toks)
    data = [i for i, t in enumerate(toks) if t[2] & P]
    res = []
    for cut in range(2, n + 1):
        pos = [p for p in data if p < cut]
        combos = list(itertools.product(range(9), repeat=len(pos))) or [()]
        T = np.repeat(t0[None], len(combos), axis=0)
        for j, p in enumerate(pos):
            T[:, p, 1] = [c[j] for c in combos]
        s = score(T, np.full(len(T), cut))
        res.append(f"cut {cut}: {s[0]:.4f} unpadded, {s.min():.4f} best padding")
    print(f"  {name}\n    " + "\n    ".join(res))

print("\n== 2. cover flows: Transformer scores of benign flow rows of fold 0's test devices")
g = lambda n: np.load(os.path.join(c26.FV, n + ".npy"), mmap_mode="r")  # noqa: E731
row_y, row_fold, row_seq, row_cut = g("row_y"), g("row_fold"), g("row_seq"), g("row_cut")
stok = g("seq_tok")
ben = np.flatnonzero((np.asarray(row_fold) == 0) & (np.asarray(row_y) == 0) & (np.asarray(row_seq) >= 0))
rng = np.random.default_rng(0)
pick = rng.choice(ben, size=min(20000, len(ben)), replace=False)
pb = c29.score_sequences(tfm, stok, np.asarray(row_seq)[pick], np.asarray(row_cut)[pick])
q = np.quantile(pb, [0.5, 0.9, 0.99])
print(f"  {len(pick):,} benign rows sampled: median {q[0]:.2e}, 90th pct {q[1]:.2e}, 99th pct {q[2]:.2e}; "
      f"share over the threshold {np.mean(pb > THR):.4f}")
for hot in (1.0, 0.81):
    # windows' B score = mean over rows; k benign rows drawn from this distribution
    for k in (5, 10, 14, 15, 20, 30):
        sims = np.array([(hot + rng.choice(pb, k).sum()) / (k + 1) for _ in range(5000)])
        print(f"  C2 row at {hot}: with {k:>2} benign rows, window score under the threshold in "
              f"{np.mean(sims < THR) * 100:5.1f}% of draws (median {np.median(sims):.4f})")
