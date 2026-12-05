"""The Gotham attack helpers (src/acre/attacks/gotham.py), on tiny synthetic inputs."""
import os
import sys
from pathlib import Path

import numpy as np
import pytest

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import tensorflow as tf  # noqa: E402
from tensorflow import keras  # noqa: E402

from acre.attacks import gotham as G  # noqa: E402
from acre.attacks.generate import build_attack, run_attack  # noqa: E402
from acre.attacks.wrappers import as_logits, wrap  # noqa: E402
from acre.models.base import compile_model  # noqa: E402

N = 48


def tokens(rng, n=N):
    """Encoded sequences with random lengths, as encode_cut produces them."""
    X = np.zeros((n, G.SEQ_LEN, G.SEQ_DIM), np.float32)
    length = rng.integers(2, G.SEQ_LEN + 1, n)
    present = np.arange(G.SEQ_LEN)[None, :] < length[:, None]
    X[:, :, 0] = rng.integers(0, 2, (n, G.SEQ_LEN))
    X[:, :, 1] = rng.integers(0, 16, (n, G.SEQ_LEN)) / 15
    X[:, :, 2:8] = rng.integers(0, 2, (n, G.SEQ_LEN, 6))
    X[:, :, 8] = present
    is_tcp = rng.random(n) < 0.7
    X[~is_tcp, :, 2:8] = 0
    return X * X[:, :, 8:9], is_tcp


@pytest.fixture(scope="module")
def seq_model():
    keras.utils.set_random_seed(0)
    inp = keras.Input((G.SEQ_LEN, G.SEQ_DIM))
    x = keras.layers.GlobalAveragePooling1D()(keras.layers.Dense(8, activation="relu")(inp))
    m = keras.Model(inp, keras.layers.Dense(2, activation="softmax")(x))
    compile_model(m, "adam", 0.01)
    X, _ = tokens(np.random.default_rng(1), 256)
    y = (X[:, :, 1].mean(axis=1) > 0.25).astype(int)
    m.fit(X, keras.utils.to_categorical(y, 2), epochs=5, verbose=0)
    return m


def test_wrap_accepts_an_explicit_sequence_shape(seq_model):
    clf = wrap(seq_model, input_shape=(G.SEQ_LEN, G.SEQ_DIM))
    assert clf.input_shape == (G.SEQ_LEN, G.SEQ_DIM)
    wrap(as_logits(seq_model), input_shape=(G.SEQ_LEN, G.SEQ_DIM), from_logits=True)


def test_wrap_still_rejects_a_flat_shape_for_a_sequence_model(seq_model):
    with pytest.raises(ValueError, match="must reshape inside the graph"):
        wrap(seq_model, G.SEQ_LEN * G.SEQ_DIM)
    with pytest.raises(ValueError, match="expected"):
        wrap(seq_model, input_shape=(G.SEQ_LEN, 3))


@pytest.mark.parametrize("name", ["fgsm", "pgd"])
def test_masked_attack_never_moves_presence_padding_or_udp_flags(seq_model, name):
    X, is_tcp = tokens(np.random.default_rng(2))
    M = G.seq_mask(X, is_tcp)
    params = {"eps": 0.3, "eps_step": 0.05, "max_iter": 5}
    atk = build_attack(name, wrap(seq_model, input_shape=(G.SEQ_LEN, G.SEQ_DIM)), params, 16)
    Xa = atk.generate(x=X, y=np.tile([0, 1], (len(X), 1)).astype(np.float32), mask=M)
    assert np.array_equal(Xa[M == 0], X[M == 0])
    assert np.abs(Xa - X).max() <= 0.3 + 1e-5
    assert (Xa[M == 1] != X[M == 1]).any()


def test_restore_frozen_undoes_unmasked_changes():
    X, is_tcp = tokens(np.random.default_rng(3))
    M = G.seq_mask(X, is_tcp)
    noisy = X + 0.2
    out = G.restore_frozen(noisy, X, M)
    assert np.array_equal(out[M == 0], X[M == 0])
    assert np.allclose(out[M == 1], noisy[M == 1])


def test_projection_gives_valid_tokens_and_keeps_the_flow_shape():
    rng = np.random.default_rng(4)
    X, is_tcp = tokens(rng)
    noisy = np.clip(X + rng.uniform(-0.6, 0.6, X.shape).astype(np.float32), 0, 1)
    P = G.project_tokens(noisy, X, is_tcp)
    assert G.is_valid_tokens(P, is_tcp)
    assert np.array_equal(P[:, :, 8], X[:, :, 8])
    assert G.is_valid_tokens(X, is_tcp)
    assert not G.is_valid_tokens(noisy, is_tcp)


def test_projection_of_a_small_step_is_the_original():
    X, is_tcp = tokens(np.random.default_rng(5))
    small = X + 0.03 * G.seq_mask(X, is_tcp)
    assert np.array_equal(G.project_tokens(small, X, is_tcp), X)


def test_unique_rows_broadcast_back_exactly():
    rng = np.random.default_rng(6)
    base = rng.random((7, 5)).astype(np.float32)
    K = base[rng.integers(0, 7, 200)]
    first, inv = G.unique_rows(K)
    assert len(first) == len(np.unique(K, axis=0))
    assert np.array_equal(K[first][inv], K)


def test_deterministic_attack_on_distinct_rows_equals_attack_on_every_row():
    rng = np.random.default_rng(7)
    keras.utils.set_random_seed(0)
    m = keras.Sequential([keras.Input((5,)), keras.layers.Dense(8, activation="relu"),
                          keras.layers.Dense(2, activation="softmax")])
    compile_model(m, "adam", 0.01)
    base = rng.random((9, 5)).astype(np.float32)
    K = base[rng.integers(0, 9, 120)]
    atk = build_attack("pgd", wrap(m, 5), {"eps": 0.1, "eps_step": 0.02, "max_iter": 5}, 32)
    full, _ = run_attack(atk, K, np.ones(len(K), int))
    first, inv = G.unique_rows(K)
    once, _ = run_attack(atk, K[first], np.ones(len(first), int))
    assert np.allclose(once[inv], full, atol=1e-6)


def test_replay_raw_keeps_untouched_values_and_inverts_moved_ones():
    rng = np.random.default_rng(8)
    raw = np.c_[rng.exponential(100, (30, 3)), rng.integers(0, 2, (30, 2))].astype(np.float32)
    T = raw.astype("float64")
    T[:, :3] = np.log1p(T[:, :3])
    lo, hi = T.min(0), T.max(0)
    span = np.where(hi > lo, hi - lo, 1.0)
    Z = np.clip((T - lo) / span, 0, 1).astype(np.float32)
    assert np.allclose(G.inverse_scale_flows(Z, lo, span, 3), raw, rtol=1e-4, atol=1e-3)
    Za = Z.copy()
    Za[:5, 0] = np.clip(Za[:5, 0] + 0.1, 0, 1)
    out = G.replay_raw(raw, Z, Za, lo, span, 3)
    assert np.array_equal(out[5:], raw[5:])
    assert np.array_equal(out[:, 1:], raw[:, 1:])
    assert (out[:5, 0] >= raw[:5, 0]).all()


def test_flow_mask_freezes_the_named_columns():
    m = G.flow_mask(4, 6, [4, 5])
    assert m[:, :4].all() and not m[:, 4:].any()


def test_scaled_params_keeps_the_step_ratio():
    p = G.scaled_params({"eps": 0.1, "eps_step": 0.01, "max_iter": 40}, 0.5)
    assert p == {"eps": 0.5, "eps_step": pytest.approx(0.05), "max_iter": 40}
    assert G.scaled_params({"max_iter": 50}, 0.5) == {"max_iter": 50}


class TinyGNN(keras.Model):
    """One mean-aggregation layer and a logit head, called as model(x, adjs)."""

    def __init__(self):
        super().__init__()
        self.own, self.nb, self.head = keras.layers.Dense(8), keras.layers.Dense(8), keras.layers.Dense(2)

    def call(self, x, adjs, training=False):
        h = tf.nn.relu(self.own(x) + self.nb(tf.sparse.sparse_dense_matmul(adjs[0], x)))
        return self.head(h)


@pytest.fixture(scope="module")
def graph():
    rng = np.random.default_rng(9)
    n, d = 40, 6
    X = rng.random((n, d)).astype(np.float32)
    e = np.array([(i, (i + 1) % n) for i in range(n)] + [((i + 1) % n, i) for i in range(n)])
    e = e[np.lexsort((e[:, 1], e[:, 0]))]
    A = tf.sparse.SparseTensor(e, np.full(len(e), 0.5, np.float32), (n, n))
    keras.utils.set_random_seed(0)
    m = TinyGNN()
    m(tf.constant(X), [A])
    return m, X, [A]


@pytest.mark.parametrize("name", ["fgsm", "bim", "pgd"])
def test_gnn_attack_moves_only_free_columns_of_attack_nodes(graph, name):
    m, X, adjs = graph
    nodes = np.array([3, 10, 22])
    Xa = G.gnn_attack(m, X, adjs, nodes, [0, 1, 2, 3], name, eps=0.1, eps_step=0.02, max_iter=5)
    d = np.abs(Xa - X)
    assert d.max() <= 0.1 + 1e-6
    keep = np.ones_like(X, bool)
    keep[np.ix_(nodes, [0, 1, 2, 3])] = False
    assert (d[keep] == 0).all()
    assert d[~keep].max() > 0
    assert Xa.min() >= 0 and Xa.max() <= 1


def test_gnn_attack_lowers_the_attack_logit_margin(graph):
    m, X, adjs = graph
    nodes = np.arange(0, 40, 4)
    Xa = G.gnn_attack(m, X, adjs, nodes, range(6), "pgd", eps=0.2, eps_step=0.02, max_iter=20)
    margin = lambda x: (lambda o: o[:, 1] - o[:, 0])(m(tf.constant(x), adjs).numpy())[nodes]  # noqa: E731
    assert margin(Xa).mean() < margin(X).mean()


def test_gnn_attack_rejects_deepfool(graph):
    m, X, adjs = graph
    with pytest.raises(ValueError, match="unknown graph attack"):
        G.gnn_attack(m, X, adjs, np.array([0]), [0], "deepfool", eps=0.1)
