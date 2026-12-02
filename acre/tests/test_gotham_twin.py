"""Tier 2: the differentiable copy of the Gotham extractor (src/acre/attacks/realizable/
gotham_twin.py) against the extractor itself, and the losses of gotham_pgd.py, on the
synthetic capture of test_realizable_gotham."""
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

tf = pytest.importorskip("tensorflow")

from acre.attacks.realizable import gotham_packets as G  # noqa: E402
from acre.attacks.realizable import gotham_pgd as PG  # noqa: E402
from acre.attacks.realizable import gotham_twin as T  # noqa: E402
from acre.extract import gotham as X  # noqa: E402
from test_realizable_gotham import ATT, NAMES, actors, assert_same, capture  # noqa: E402

CAPS = {"default": 20.0, "DDoS": 2.0}


@pytest.fixture()
def tab():
    return capture()[1]


def no_psh(tab):
    """The capture with PSH cleared on the brute-forcer's data segments, so PSH is a variable."""
    t = {k: v.copy() for k, v in tab.items()}
    m = (t["src"] == ATT) & (t["proto"] == G.TCP) & (t["payload"] > 0)
    t["flags"][m] = t["flags"][m] & ~G.PSH
    return t


def sync(tab, space, x, split=None):
    """The re-sync: variables -> Edits -> changed capture -> traced extraction -> plan."""
    hosts, t0 = actors(tab)
    s = Twin0(space).pace(tf.constant(x["u"], tf.float64)).numpy() if space.n_u else None
    out, _ = G.apply_edits(tab, NAMES, hosts, space.edits(x, split, s=s), t0, CAPS)
    assert not G.check(tab, out, NAMES, hosts)
    ex, tr = T.trace_capture("dev", None, out, "scn")
    return out, ex, T.build_plan(0, tab, out, tr, space.vars[0])


def Twin0(space):
    return T.Twin(space, [])


def make_space(tab):
    hosts, t0 = actors(tab)
    return T.Space([tab], NAMES, hosts, t0, CAPS)


def tensors(x):
    return [tf.constant(x[k], tf.float64) for k in ("x_pad", "x_psh", "u")]


def random_x(space, rng, lo=0.0, hi=1.0):
    return {k: rng.uniform(lo, hi, len(v)) for k, v in space.zeros().items()}


def compare_views(out, ex, plan, space, x):
    tw = T.Twin(space, [plan])
    pk, _ = tw.packets(*tensors(x))
    L, t, psh = (v.numpy() for v in pk[0])
    # packets: the copy's lengths and times are the changed capture's
    assert np.array_equal(L, out["length"][plan.P].astype(float))
    assert np.array_equal(t, out["us"][plan.P].astype(float))
    assert np.array_equal(psh, ((out["flags"][plan.P] & G.PSH) > 0).astype(float))
    # view A: every causal row of a live flow
    A = tw.view_a(pk)[0].numpy()
    ref = T.extractor_blocks(ex).set_index(["uid", "window"])
    got = pd.DataFrame(A, columns=T.A_FEATS, index=pd.MultiIndex.from_arrays([plan.b_uid, plan.b_window]))
    want = ref.loc[got.index, T.A_FEATS].astype(float)
    np.testing.assert_allclose(got.to_numpy(), want.to_numpy(), rtol=1e-12, atol=1e-9)
    assert np.array_equal(got.to_numpy().astype(np.float32), want.to_numpy().astype(np.float32))
    # view B: the tokens and every row's cut
    B = tw.view_b(pk)[0].numpy()
    toks = T.extractor_tokens(ex)
    f = ex.flows_frame()
    w0 = dict(zip(f["uid"], f["window"]))
    tw_of = {int(u): w for u, w in zip(f["uid"], ex.seqs_array()[2])} if len(f) else {}
    for i, (u, w, q, c) in enumerate(zip(plan.b_uid, plan.b_window, plan.b_seq, plan.b_cut)):
        if q < 0:
            assert int(u) not in toks
            continue
        ref_t = toks[int(u)]
        n = int((ref_t[:, 1] >= 0).sum())
        assert np.array_equal(B[q, :, 0], ref_t[:, 0].astype(float))
        assert np.allclose(B[q, :, 1] * 15.0, ref_t[:, 1])
        for b in range(6):
            assert np.array_equal(B[q, :, 2 + b], ((ref_t[:, 2] >> b) & 1).astype(float)), (u, b)
        offs = ex.seqs_array()[2][list(ex.seqs_array()[0]).index(int(f.loc[f.uid == u, "flow_id"].iloc[0]))]
        assert c == int(((offs >= 0) & (offs <= w - w0[int(u)])).sum()), (u, w)
        del n
    # view C: every live host window
    C = tw.view_c(pk)[0].numpy()
    h = ex.hosts_frame()
    h["src"] = [int.from_bytes(__import__("socket").inet_aton(a), "big") for a in h["meta_host"]]
    hh = h.set_index(["src", "window"]).loc[pd.MultiIndex.from_arrays([plan.h_src, plan.h_win]), T.C_FEATS]
    want = hh.to_numpy(np.float64)
    defined = ~np.isnan(want)
    assert np.array_equal(defined[:, [7, 8]], plan.h_gap_def) and np.array_equal(defined[:, [9, 10]], plan.h_ipt_def)
    np.testing.assert_allclose(C[defined], want[defined], rtol=1e-12, atol=1e-12)
    assert (C[~defined] == 0).all()
    return tw


def test_tracing_changes_no_view(tab):
    ex, tr = T.trace_capture("dev", None, tab, "scn")
    ref = X.DeviceExtractor("dev", None)
    ref.consume_packets(tab, "scn")
    assert_same(ex, ref)
    assert all(len(v) == len(tab["us"]) for v in tr.values())
    assert (tr["uid"][tab["ip"] == 0] == -1).all()


def test_space_variables_follow_apply_edits_keys(tab):
    sp = make_space(no_psh(tab))
    hosts, t0 = actors(tab)
    assert sp.n_pad > 0 and sp.n_psh > 0 and sp.n_u > 0
    assert set(sp.pace_keys) == set(t0)
    # padding every variable fully pads every eligible attacker packet to 1500
    x = sp.zeros()
    x["x_pad"][:] = 1.0
    out, _ = G.apply_edits(no_psh(tab), NAMES, hosts, sp.edits(x), t0, CAPS)
    att, _ = G.attacker_rows(no_psh(tab), NAMES, hosts)
    elig = att & ((tab["payload"] > 0) | (tab["proto"] == G.UDP))
    r = out["row"]
    assert (out["length"][np.isin(r, np.flatnonzero(elig))] == G.MAX_IP_LEN).all()
    assert (out["length"][np.isin(r, np.flatnonzero(~elig))] == tab["length"][r[np.isin(r, np.flatnonzero(~elig))]]).all()


def test_copy_is_the_extractor_with_no_edits(tab):
    t = no_psh(tab)
    sp = make_space(t)
    x = sp.zeros()
    out, ex, plan = sync(t, sp, x)
    for k in X.PACKET_FIELDS:
        assert np.array_equal(out[k], t[k])
    assert len(plan.b_uid) and len(plan.h_src) and plan.n_seq
    compare_views(out, ex, plan, sp, x)


@pytest.mark.parametrize("seed", [0, 1, 2])
def test_copy_is_the_extractor_at_random_edits(tab, seed):
    """At the variables of a re-sync, the copy equals the extractor run on apply_edits'
    capture, in every view (pace changes minutes, so blocks and windows move too)."""
    t = no_psh(tab)
    sp = make_space(t)
    x = random_x(sp, np.random.default_rng(seed))
    out, ex, plan = sync(t, sp, x)
    compare_views(out, ex, plan, sp, x)


def test_capture_without_the_attacker_gives_an_empty_plan(tab):
    """A scenario's capture on a device that never saw its attacker: no live flow or host
    window, and the copy runs over it next to a capture that has them."""
    t = no_psh(tab)
    hosts, t0 = actors(t)
    keep = ~np.isin(t["src"], list(hosts)) & ~np.isin(t["dst"], list(hosts))
    quiet = {k: v[keep] for k, v in t.items()}
    sp = T.Space([t, quiet], NAMES, hosts, t0, CAPS)
    x = random_x(sp, np.random.default_rng(3))
    s = Twin0(sp).pace(tf.constant(x["u"], tf.float64)).numpy() if sp.n_u else None
    plans = []
    for i, c in enumerate((t, quiet)):
        out, _ = G.apply_edits(c, NAMES, hosts, sp.edits(x, None, s=s), t0, CAPS)
        ex, tr = T.trace_capture("dev", None, out, "scn")
        plans.append(T.build_plan(i, c, out, tr, sp.vars[i]))
    assert len(plans[0].b_uid) and not len(plans[1].b_uid) and not len(plans[1].h_src) and not len(plans[1].P)
    tw = T.Twin(sp, plans)
    pk, _ = tw.packets(*tensors(x))
    assert [a.shape[0] for a in tw.view_a(pk)] == [len(plans[0].b_uid), 0]
    assert [b.shape[0] for b in tw.view_b(pk)] == [plans[0].n_seq, 0]
    assert [c.shape[0] for c in tw.view_c(pk)] == [len(plans[0].h_src), 0]


def test_copy_with_a_split_connection(tab):
    """Split inserts handshakes and moves ports; the copy holds them fixed and still matches."""
    t = no_psh(tab)
    sp = make_space(t)
    x = random_x(sp, np.random.default_rng(5), 0.0, 0.5)
    out, ex, plan = sync(t, sp, x, split={"BruteForce": 4})
    assert (out["inserted"] == 1).any()
    compare_views(out, ex, plan, sp, x)


def test_gradient_matches_finite_differences(tab):
    t = no_psh(tab)
    sp = make_space(t)
    rng = np.random.default_rng(3)
    x = random_x(sp, rng, 0.2, 0.8)
    _, _, plan = sync(t, sp, x)
    tw = T.Twin(sp, [plan])
    wA = rng.normal(size=(len(plan.b_uid), 21))
    wC = rng.normal(size=(len(plan.h_src), 11))
    scale_a = np.r_[1.0, 1.0, 1.0, 1e-3, 1e-3, 1e-2, 1e-2, 1e-2, 1e-2, 1.0, 1.0, 1.0, 1.0,
                    1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1e-3, 1.0]
    scale_c = np.r_[1.0, 1e-3, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]

    def f(xp, xs, u):
        pk, _ = tw.packets(xp, xs, u, exact=False)
        B = tw.view_b(pk, exact=False)[0]
        return (tf.reduce_sum(tw.view_a(pk)[0] * wA * scale_a) + tf.reduce_sum(tw.view_c(pk)[0] * wC * scale_c)
                + tf.reduce_sum(B[:, :, 1]))

    v = [tf.Variable(a) for a in tensors(x)]
    with tf.GradientTape() as tape:
        y = f(*v)
    grads = [tf.convert_to_tensor(g).numpy() if g is not None else np.zeros(len(a.numpy()))
             for g, a in zip(tape.gradient(y, v), v)]
    h = 1e-6
    checked = 0
    for gi, name in enumerate(("x_pad", "x_psh", "u")):
        for j in rng.choice(len(x[name]), size=min(8, len(x[name])), replace=False):
            xp = {k: a.copy() for k, a in x.items()}
            xm = {k: a.copy() for k, a in x.items()}
            xp[name][j] += h
            xm[name][j] -= h
            fd = (f(*tensors(xp)).numpy() - f(*tensors(xm)).numpy()) / (2 * h)
            assert np.isclose(grads[gi][j], fd, rtol=1e-4, atol=1e-6), (name, j, grads[gi][j], fd)
            checked += 1
    assert checked >= 12
    assert np.abs(grads[0]).sum() > 0 and np.abs(grads[2]).sum() > 0


def test_size_bin_straight_through_is_the_extractor():
    L = np.arange(0, 1600, dtype=np.float64)
    got = T.size_bin_st(tf.constant(L)).numpy()
    assert np.array_equal(got, [X.size_bin(int(v)) for v in L])
    # small packets (bin 0) still have a gradient toward bin 1; past 1514 there is none
    v = tf.Variable(np.r_[40.0, 64.0, 600.0, 1600.0])
    with tf.GradientTape() as tape:
        b = tf.reduce_sum(T.size_bin_st(v) * np.r_[1.0, 10.0, 100.0, 1000.0])
    g = tape.gradient(b, v).numpy()
    assert g[0] > 0 and g[1] > 0 and g[2] > 0 and g[3] == 0


# ------------------------------------------------------------------ the losses
def test_rung4_margin_sign_is_the_conformal_decision():
    rng = np.random.default_rng(0)
    cal = rng.beta(1, 8, 2000)
    vc = PG.ViewCal(cal, 0.01 / 3)
    s = np.r_[rng.uniform(0, 1, 3000), vc.thr, np.nextafter(vc.thr, 1)]
    alert = vc.p_exact(s) <= 0.01 / 3
    m = vc.margin4(tf.constant(PG.np_logit(s))).numpy()
    assert np.array_equal(m > 0, alert)


def test_smooth_log_p_is_exact_forward_and_has_a_gradient_past_the_largest_score():
    rng = np.random.default_rng(1)
    cal = rng.beta(1, 8, 500)
    vc = PG.ViewCal(cal, 0.01 / 3)
    s = np.r_[0.001, 0.05, 0.3, 0.9999]
    L = tf.Variable(PG.np_logit(s))
    with tf.GradientTape() as tape:
        lp = vc.log_p(L, s)
    assert np.allclose(np.exp(lp.numpy()), vc.p_exact(s))
    g = tape.gradient(lp, L).numpy()
    assert g[-1] < 0                       # beyond every calibration score: still pulls down


def test_rung4_loss_pulls_every_view_above_its_threshold_not_only_the_largest():
    rng = np.random.default_rng(3)
    cals = [PG.ViewCal(rng.beta(1, 8, 800), 0.01 / 3) for _ in range(3)]
    r4 = PG.Rung4Loss(cals)
    # one window: B saturated far above its threshold, A just above, C well below
    s = np.array([[cals[0].thr + 0.01, 1 - 1e-9, 1e-4]])
    L = tf.Variable(PG.np_logit(s))
    with tf.GradientTape(persistent=True) as tape:
        vm = r4.view_margins(L)
        loss_sum = PG.attack_loss(vm)
        loss_max = PG.attack_loss(r4.margins(L))
    assert np.allclose(tf.reduce_max(vm, axis=1).numpy(), r4.margins(L).numpy())
    g_sum, g_max = tape.gradient(loss_sum, L).numpy()[0], tape.gradient(loss_max, L).numpy()[0]
    assert g_max[0] == 0 and g_max[1] > 0            # the max sends everything to B
    assert g_sum[0] > 0.3 and g_sum[1] > 0.3         # the sum also pulls A
    assert g_sum[2] < 0.01                           # a view far below its threshold barely pulls
    # a window silent by the margin in every view costs (almost) nothing
    quiet = PG.attack_loss(r4.view_margins(tf.constant(PG.np_logit(np.full((1, 3), 1e-6)))))
    assert float(quiet) < 0.05


def test_rung5_margin_is_the_fitted_rule():
    from sklearn.linear_model import LogisticRegression
    rng = np.random.default_rng(2)
    cals = [PG.ViewCal(rng.beta(1, 8, 800), 0.01 / 3) for _ in range(3)]
    S = rng.uniform(0, 1, (400, 3))
    Z = -np.log10(np.column_stack([c.p_exact(S[:, j]) for j, c in enumerate(cals)]))
    y = (Z.sum(axis=1) > 2).astype(int)
    lr = LogisticRegression().fit(Z, y)
    thr = 0.4
    r5 = PG.Rung5Loss(cals, lr.coef_[0], lr.intercept_[0], thr)
    m = r5.margins(tf.constant(PG.np_logit(S)), S).numpy()
    assert np.array_equal(m >= 0, lr.predict_proba(Z)[:, 1] >= thr)


def test_window_scores_combine_live_and_fixed_rows():
    s = tf.constant([0.2, 0.9, 0.4])
    win = np.array([0, 0, 1])
    mx = PG.window_scores(s, win, 3, np.array([0.5, 0.95, -np.inf]), None, np.array([1.0, 1.0, 0.0]), "max").numpy()
    assert np.allclose(mx, [0.9, 0.95, -1.0])
    mn = PG.window_scores(s, win, 3, None, np.array([1.0, 0.0, 0.0]), np.array([2.0, 0.0, 0.0]), "mean").numpy()
    assert np.allclose(mn, [(0.2 + 0.9 + 1.0) / 4, 0.4, -1.0])


def test_window_logits_are_the_window_scores_in_logit_units_and_keep_a_gradient_when_saturated():
    rng = np.random.default_rng(4)
    z = np.r_[rng.normal(0, 3, 9), 40.0, 45.0]           # the last window: float32 p == 1 exactly
    w = np.r_[np.repeat([0, 1, 2], 3), 3, 3]
    p = 1.0 / (1.0 + np.exp(-z))
    mx = PG.window_logits(tf.constant(z), w, 5, "max").numpy()
    assert np.allclose(mx[:4], [z[w == k].max() for k in range(4)]) and mx[4] == 0.0
    wt = rng.uniform(0.5, 2.0, len(z))
    fs, fc = np.r_[0.3, 0.0, 1.2, 0.0, 0.0], np.r_[1.0, 0.0, 2.0, 0.0, 0.0]
    zt = tf.Variable(z)
    with tf.GradientTape() as tape:
        mn = PG.window_logits(zt, w, 5, "mean", wt, fs, fc)
        total = tf.reduce_sum(mn)
    for k in range(3):
        q = (np.sum(wt[w == k] * p[w == k]) + fs[k]) / (np.sum(wt[w == k]) + fc[k])
        assert np.isclose(mn.numpy()[k], np.log(q) - np.log1p(-q))
    # saturated: logit of the mean = log(sum w sigma(z)) - log(sum w sigma(-z)), finite and exact
    want = np.log(wt[9] + wt[10]) - np.log(wt[9] * np.exp(-40.0) + wt[10] * np.exp(-45.0))
    assert np.isclose(mn.numpy()[3], want, rtol=1e-9) and mn.numpy()[4] == 0.0
    g = tape.gradient(total, zt).numpy()
    assert g[9] > 0 and g[10] > 0                          # saturated rows still pull
