"""ART attacks on the Gotham view models (scripts/30 and 31).

The CICIoT2023 attack code (``generate.py``, ``wrappers.py``) assumes one flat,
[0,1]-scaled input per row. The three Gotham views each break that assumption in a
different way, and this module holds what each one needs:

* **View A, LightGBM on raw flow statistics.** Trees have no gradient, so the attack
  runs on a differentiable surrogate that imitates the LightGBM, in the MinMax space
  of ``scale_flows``, and the result is mapped back to raw units and replayed against
  the LightGBM (a transfer attack). ``replay_raw`` does the mapping back.
* **View B, a Transformer on (32, 9) packet tokens.** The input is discrete: a
  direction bit, a size bin in k/15, six TCP flag bits and a presence mask. ``seq_mask``
  says which entries an attack may move, and ``project_tokens`` rounds a perturbed
  input back to tokens a real packet could have.
* **View C, a GNN over the whole window graph.** ART wraps a model that maps one
  sample to one prediction; a graph model maps every node's features to every node's
  prediction at once. ``gnn_attack`` is the same L-inf FGSM / BIM / PGD that ART runs,
  written directly on the full graph.

Flood traffic repeats the same few inputs millions of times. The attacks used here
are deterministic for a given input (no random start), so ``unique_rows`` lets each
distinct input be attacked once and the result broadcast back, which is exact.
"""

from __future__ import annotations

import numpy as np

SEQ_LEN, SEQ_DIM = 32, 9
DIR_CH, SIZE_CH, MASK_CH = 0, 1, 8
FLAG_CHS = slice(2, 8)
N_SIZE_BINS = 15                       # size_bin is an integer 0..15, stored as bin / 15


# ------------------------------------------------------------------------ dedup
def unique_rows(K: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Indices of the first occurrence of each distinct row of ``K``, and the inverse
    map, so that ``K[first][inverse] == K``. Rows are compared byte for byte."""
    K = np.ascontiguousarray(K.reshape(len(K), -1))
    _, first, inv = np.unique(K.view([("", K.dtype)] * K.shape[1]),
                              return_index=True, return_inverse=True)
    return first.astype(np.int64), inv.ravel().astype(np.int64)


# ---------------------------------------------------------------------- view A
def inverse_scale_flows(Z: np.ndarray, lo: np.ndarray, span: np.ndarray, n_log: int) -> np.ndarray:
    """Undo ``scale_flows`` (log1p on the first ``n_log`` columns, then MinMax). The
    flow statistics are non-negative, so the absolute value it took is not lost."""
    X = Z.astype("float64") * span + lo
    X[:, :n_log] = np.expm1(np.maximum(X[:, :n_log], 0.0))
    return X


def replay_raw(X_raw: np.ndarray, Z_clean: np.ndarray, Z_adv: np.ndarray,
               lo: np.ndarray, span: np.ndarray, n_log: int) -> np.ndarray:
    """Raw-unit rows for the tree model: the untouched entries keep their exact raw
    value, and only the entries the attack moved are mapped back from the scaled space.

    Mapping every entry back would not be exact: ``scale_flows`` clips to the training
    range, so a test value outside it cannot be recovered from its scaled form."""
    out = np.asarray(X_raw, dtype="float64").copy()
    moved = Z_adv != Z_clean
    inv = inverse_scale_flows(Z_adv, lo, span, n_log)
    out[moved] = inv[moved]
    return out.astype(np.asarray(X_raw).dtype)


def flow_mask(n_rows: int, n_features: int, frozen: list[int] | np.ndarray) -> np.ndarray:
    """ART mask for flow rows: 1 where the attack may move a feature, 0 where not."""
    m = np.ones((n_rows, n_features), dtype=np.float32)
    m[:, list(frozen)] = 0.0
    return m


# ---------------------------------------------------------------------- view B
def seq_mask(X: np.ndarray, is_tcp: np.ndarray) -> np.ndarray:
    """ART mask for encoded token sequences, shape (n, 32, 9).

    Free: direction, size bin, and (TCP flows only) the six flag bits, at positions
    where a packet exists. Frozen: the presence channel (it decides how many packets
    the flow has, which a per-packet edit cannot change), every padded position, and
    the flag bits of non-TCP flows, which carry no TCP header."""
    present = X[:, :, MASK_CH] > 0.5
    m = np.zeros(X.shape, dtype=np.float32)
    m[:, :, DIR_CH] = present
    m[:, :, SIZE_CH] = present
    m[:, :, FLAG_CHS] = (present & np.asarray(is_tcp, bool)[:, None])[:, :, None]
    return m


def restore_frozen(X_adv: np.ndarray, X_clean: np.ndarray, mask: np.ndarray) -> np.ndarray:
    """Put frozen entries back. ART's DeepFool takes no mask, so its output is passed
    through this; for the masked attacks it is a no-op."""
    return np.where(mask > 0, X_adv, X_clean).astype(np.float32)


def project_tokens(X_adv: np.ndarray, X_clean: np.ndarray, is_tcp: np.ndarray) -> np.ndarray:
    """Round a perturbed encoding back to valid packet tokens: direction and flag bits
    to {0, 1}, the size channel to the nearest k/15, presence as it was, padding zero,
    and no flags on non-TCP flows."""
    P = np.clip(np.asarray(X_adv, dtype=np.float32), 0.0, 1.0).copy()
    P[:, :, DIR_CH] = np.round(P[:, :, DIR_CH])
    P[:, :, SIZE_CH] = np.round(P[:, :, SIZE_CH] * N_SIZE_BINS) / N_SIZE_BINS
    P[:, :, FLAG_CHS] = np.round(P[:, :, FLAG_CHS])
    P[~np.asarray(is_tcp, bool), :, FLAG_CHS] = 0.0
    P[:, :, MASK_CH] = X_clean[:, :, MASK_CH]
    P *= X_clean[:, :, MASK_CH:MASK_CH + 1]
    return P.astype(np.float32)


def is_valid_tokens(X: np.ndarray, is_tcp: np.ndarray) -> bool:
    """True iff every row decodes to tokens a real flow could carry."""
    bits = np.r_[DIR_CH, np.arange(2, 8), MASK_CH]
    ok = np.isin(X[:, :, bits], (0.0, 1.0)).all()
    size = X[:, :, SIZE_CH] * N_SIZE_BINS
    ok &= bool(np.allclose(size, np.round(size), atol=1e-5)) and bool((size >= -1e-6).all()) \
        and bool((size <= N_SIZE_BINS + 1e-6).all())
    present = X[:, :, MASK_CH:MASK_CH + 1]
    ok &= bool((X * (1 - present) == 0).all())
    ok &= bool((X[~np.asarray(is_tcp, bool)][:, :, FLAG_CHS] == 0).all())
    return bool(ok)


# ---------------------------------------------------------------------- view C
GNN_ATTACKS = ("fgsm", "bim", "pgd")


def gnn_attack(model, X: np.ndarray, adjs, nodes: np.ndarray, free_cols, name: str,
               eps: float, eps_step: float | None = None, max_iter: int = 1) -> np.ndarray:
    """Untargeted L-inf FGSM, BIM or PGD on a graph model, moving only ``free_cols`` of
    the ``nodes`` rows (the attacker's own windows) and keeping every value in [0, 1].

    The loss is the cross-entropy of the attack nodes' logits against the attack class,
    summed over those nodes, and is ascended by signed-gradient steps, as ART does. BIM
    and PGD here are the same algorithm (PGD without a random start, ART's setting in
    config/attacks.yaml); both names are kept so the tables line up with views A and B.
    ``model(x, adjs, training=False)`` must return logits."""
    import tensorflow as tf
    name = name.lower()
    if name not in GNN_ATTACKS:
        raise ValueError(f"unknown graph attack {name!r}; expected one of {GNN_ATTACKS}")
    if name == "fgsm":
        steps, step = 1, float(eps)
    else:
        if eps_step is None:
            raise ValueError(f"{name} needs eps_step")
        steps, step = int(max_iter), float(eps_step)

    X0 = tf.constant(np.asarray(X, dtype=np.float32))
    M = np.zeros(X.shape, dtype=np.float32)
    M[np.ix_(np.asarray(nodes), np.asarray(free_cols))] = 1.0
    M = tf.constant(M)
    idx = tf.constant(np.asarray(nodes, dtype=np.int64))
    target = tf.one_hot(tf.ones(len(nodes), dtype=tf.int32), 2)
    loss_fn = tf.keras.losses.CategoricalCrossentropy(from_logits=True,
                                                      reduction=tf.keras.losses.Reduction.SUM)

    @tf.function
    def grad(x):
        with tf.GradientTape() as tape:
            tape.watch(x)
            loss = loss_fn(target, tf.gather(model(x, adjs, training=False), idx))
        return tape.gradient(loss, x)

    Xa = X0
    for _ in range(steps):
        Xa = Xa + step * tf.sign(grad(Xa)) * M
        Xa = tf.clip_by_value(tf.clip_by_value(Xa, X0 - eps, X0 + eps), 0.0, 1.0)
    return Xa.numpy()


# ----------------------------------------------------------------- attack params
def scaled_params(params: dict, eps: float) -> dict:
    """The attack's config block at another budget, with the step size scaled by the
    same factor, so BIM and PGD keep the same number of steps to the edge of the ball."""
    p = dict(params)
    if "eps" in p:
        if "eps_step" in p:
            p["eps_step"] = float(p["eps_step"]) * float(eps) / float(p["eps"])
        p["eps"] = float(eps)
    return p
