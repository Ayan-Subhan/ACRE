"""Exhaustive check of plan step 2 on fold 0 mirai-dos C2: every combination of size bins (0..8)
on the C2 connection's data packets, scored by the real Transformer (seed 42), for each cut the
alerting windows see. Also: the same with the pure ACKs blanked (not allowed; shows what drives it)."""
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
st = os.path.join(c29.VIEWS_DIR, "fold0_seed42")
tfm = c29.build_transformer()
tfm.load_weights(st + "_b_transformer.weights.h5")

S, A, P = 0x02, 0x10, 0x08
F, B = 1, 0
# the C2 connection, as the trace printed it (direction, bin, flags), 16 tokens
base = [(F, 0, S), (B, 0, S | A), (F, 0, A), (F, 0, A | P), (B, 0, A), (F, 0, A | P), (B, 0, A), (F, 0, A | P),
        (B, 0, A), (B, 0, A | P), (F, 0, A), (B, 0, A), (F, 0, A), (B, 0, A), (F, 0, A), (B, 0, A)]
tok0 = np.zeros((32, 3), np.uint8)
tok0[:16] = np.array(base, np.uint8)
data_pos = [i for i, t in enumerate(base) if t[2] & P]
print("data packets at", data_pos)


def score(toks, cut):
    X = c26.encode_cut(np.asarray(toks, np.uint8), np.full(len(toks), cut))
    return tfm.predict(X, batch_size=8192, verbose=0)[:, 1]


for cut in (7, 12, 14, 16):
    pos = [p for p in data_pos if p < cut]
    combos = list(itertools.product(range(9), repeat=len(pos)))
    T = np.repeat(tok0[None], len(combos), axis=0)
    for j, p in enumerate(pos):
        T[:, p, 1] = [c[j] for c in combos]
    s = score(T, cut)
    k = int(np.argmin(s))
    print(f"cut {cut}: {len(combos)} combinations of bins on data packets {pos}: min score {s[k]:.6f} "
          f"at bins {combos[k]}; share under 0.069: {(s < 0.068885).mean():.4f}; under 0.41: {(s < 0.41).mean():.4f}")
    # diagnosis only (not allowed): blank every pure ACK as well
    ack = [i for i in range(cut) if base[i][2] == A]
    T2 = T.copy()
    T2[:, ack, :] = 0
    s2 = score(T2, cut)
    print(f"        same, with the {len(ack)} pure ACKs blanked (not an allowed edit): min {s2.min():.6f}")

print("\nshort prefixes (what a split connection would show before its window ends):")
for cut in range(2, 7):
    pos = [p for p in data_pos if p < cut]
    combos = list(itertools.product(range(9), repeat=len(pos))) or [()]
    T = np.repeat(tok0[None], len(combos), axis=0)
    for j, p in enumerate(pos):
        T[:, p, 1] = [c[j] for c in combos]
    s = score(T, cut)
    print(f"  cut {cut}: unpadded {s[0]:.6f}, best padding {s.min():.6f}")
# a split connection that closes right after its data: SYN, SYN-ACK, ACK, data+PSH, FIN-ACK (own), FIN-ACK (peer), ACK
FA = 0x01 | A
short = np.zeros((32, 3), np.uint8)
short[:7] = np.array([(F, 0, S), (B, 0, S | A), (F, 0, A), (F, 0, A | P), (F, 0, FA), (B, 0, FA), (F, 0, A)], np.uint8)
for cut in range(4, 8):
    T = np.repeat(short[None], 9, axis=0)
    T[:, 3, 1] = range(9)
    s = score(T, cut)
    print(f"  one-message connection, cut {cut}: unpadded {s[0]:.6f}, best padding {s.min():.6f}")
