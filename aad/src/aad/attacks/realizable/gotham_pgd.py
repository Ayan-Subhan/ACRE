"""Tier 2 (``pkt_pgd``): the losses and the step, against the deployed decision.

An attack (every bot of one class in one scenario, as a test fold sees it) evades when
none of its windows alerts. The losses here are written on the rules as fitted on clean
data (scripts/31 ``Rules``), not on a view model:

* rung 4 alerts on a window when any view's conformal p-value is at most alpha / 3. With
  n calibration scores that is a score above the view's threshold t_v, the
  (K + 1)-th largest calibration score, K = floor(alpha / 3 (n + 1)) - 1. The window's
  margin is max_v [logit s_v - logit t_v]: silent iff <= 0 (rung 4's 'suspected
  evasion' is an alert too, and needs view C above its threshold).
* rung 5 alerts when its logistic regression on -log10 p crosses its threshold. The
  p-value is a step function of the score, so its gradient is taken from a piecewise
  linear interpolation of log p in logit(score) between the calibration scores, with a
  slope continued past the largest of them (where the exact p-value is floored at
  1 / (n + 1) and has no gradient at all): straight-through, the exact value forward.

Both take window *logits* L, not scores: forward L is logit of the exact window score,
backward it is the models' pre-softmax z1 - z0 (``window_logits``). On confident attack
rows the float32 probability is exactly 1, and neither it nor logit(p) has a gradient
there; the logits do. Rung 5's forward p-value comes from the exact scores ``S``.

Over the attack's windows the loss is a soft maximum (log-sum-exp), since the worst window
decides; each window enters through a softplus hinge at margin ``delta``, so windows
already silent by the margin stop pulling. ``step`` is L-inf PGD: a signed gradient step,
then the projection onto [0, 1] (every variable's range is its floor).
"""

from __future__ import annotations

import math

import numpy as np

EPS_P = 1e-12


def _tf():
    import tensorflow as tf
    return tf


def logit(p):
    tf = _tf()
    p = tf.clip_by_value(p, EPS_P, 1.0 - EPS_P)
    return tf.math.log(p) - tf.math.log1p(-p)


def _np_logit(p):
    p = np.clip(np.asarray(p, np.float64), EPS_P, 1.0 - EPS_P)
    return np.log(p) - np.log1p(-p)


class ViewCal:
    """One view's calibration scores (benign validation windows of the fold)."""

    def __init__(self, cal: np.ndarray, per_view: float):
        self.cal = np.sort(np.asarray(cal, np.float64))
        n = len(self.cal)
        self.n = n
        K = int(math.floor(per_view * (n + 1) - 1))
        # silent iff at least K + 1 calibration scores are >= s
        self.thr = float(self.cal[::-1][K]) if K < n else np.inf
        self.k = K
        # knots of the smooth p: logit of the distinct calibration scores, and log p there
        u = np.unique(self.cal)
        n_ge = n - np.searchsorted(self.cal, u, side="left")
        self.kx = _np_logit(u)
        self.ky = np.log((1.0 + n_ge) / (n + 1.0))
        self.floor = math.log(1.0 / (n + 1.0))

    def p_exact(self, s: np.ndarray) -> np.ndarray:
        n_ge = self.n - np.searchsorted(self.cal, np.asarray(s, np.float64), side="left")
        return (1.0 + n_ge) / (self.n + 1.0)

    def margin4(self, L):
        """logit s - logit t_v from window logits L (rung 4: silent iff <= 0)."""
        tf = _tf()
        if not np.isfinite(self.thr):
            return tf.fill(tf.shape(L), tf.constant(-50.0, tf.float64))
        return L - float(_np_logit(self.thr))

    def log_p(self, L, s, slope: float = 1.0):
        """log p: the exact conformal p of the scores ``s`` forward, the gradient of a
        piecewise linear interpolation in the window logits ``L`` back."""
        tf = _tf()
        x = L
        kx, ky = self.kx, self.ky
        # piecewise linear in logit(s); flat below the smallest score, sloped above the largest
        i = tf.clip_by_value(tf.searchsorted(tf.constant(kx), tf.stop_gradient(x), side="right") - 1, 0, len(kx) - 1)
        x0, y0 = tf.gather(kx, i), tf.gather(ky, i)
        nxt = tf.minimum(i + 1, len(kx) - 1)
        x1 = tf.gather(kx, nxt)
        y1 = tf.gather(np.r_[ky[1:], self.floor], i)
        w = tf.where(x1 > x0, (x - x0) / tf.where(x1 > x0, x1 - x0, tf.ones_like(x1)), tf.zeros_like(x))
        inside = y0 + tf.clip_by_value(w, 0.0, 1.0) * (y1 - y0)
        smooth = tf.where(x < kx[0], tf.zeros_like(x),
                          tf.where(x > kx[-1], self.floor - slope * (x - kx[-1]), inside))
        exact = tf.constant(np.log(self.p_exact(np.asarray(s, np.float64))), tf.float64)
        return smooth + tf.stop_gradient(exact - smooth)


class Rung4Loss:
    def __init__(self, cals: list[ViewCal]):
        self.cals = cals

    def margins(self, L, S=None):
        """L: (n_windows, 3) window logits of views A, B, C -> (n_windows,) margins."""
        tf = _tf()
        return tf.reduce_max(self.view_margins(L), axis=1)

    def view_margins(self, L):
        """(n_windows, 3): each view's logit s_v - logit t_v. The loss uses these, not
        their max: on a window where one view is saturated far above its threshold the
        max routes the whole gradient to that view, and edits that would lower the
        others (and, in time, it) get none (the Nov 25 pilot's rung 4 runs stalled so)."""
        tf = _tf()
        return tf.stack([c.margin4(L[:, j]) for j, c in enumerate(self.cals)], axis=1)


class Rung5Loss:
    def __init__(self, cals: list[ViewCal], coef: np.ndarray, intercept: float, thr: float):
        self.cals = cals
        self.w = np.asarray(coef, np.float64).ravel()
        self.b = float(intercept)
        self.t = float(_np_logit(thr))

    def margins(self, L, S):
        """L: window logits (the gradient's path), S: the exact window scores (numpy)."""
        tf = _tf()
        S = np.asarray(S, np.float64)
        z = tf.stack([-c.log_p(L[:, j], S[:, j]) / math.log(10.0) for j, c in enumerate(self.cals)], axis=1)
        return tf.reduce_sum(z * self.w, axis=1) + self.b - self.t


def attack_loss(margins, delta: float = 0.5, tau: float = 1.0):
    """Soft maximum over the attack's windows of a softplus hinge at margin ``delta``.
    ``margins`` of shape (n_windows, n_views) hinge each view and sum them per window
    (rung 4: silent needs every view below its threshold)."""
    tf = _tf()
    h = tau * tf.nn.softplus((margins + delta) / tau)
    if len(margins.shape) == 2:
        h = tf.reduce_sum(h, axis=1)
    return tau * tf.reduce_logsumexp(h / tau)


def step(x: np.ndarray, g: np.ndarray, size: float) -> np.ndarray:
    """L-inf PGD: x - size sign(g), projected onto [0, 1]."""
    return np.clip(x - size * np.sign(g), 0.0, 1.0)


def window_scores(row_score, row_win, n_win, fixed_max, fixed_sum, fixed_cnt, agg: str):
    """Window max or mean over the live rows credited to each window (``row_win``) and the
    windows' fixed rows (their max, sum and count). NaN where a window has no row."""
    tf = _tf()
    row_score = tf.cast(row_score, tf.float64)
    cnt_live = np.bincount(row_win, minlength=n_win).astype(np.float64)
    if agg == "max":
        live = tf.math.unsorted_segment_max(row_score, row_win, n_win)
        live = tf.where(cnt_live > 0, live, tf.constant(-np.inf, tf.float64) * tf.ones(n_win, tf.float64))
        out = tf.maximum(live, fixed_max)
    else:
        tot = tf.math.unsorted_segment_sum(row_score, row_win, n_win) + fixed_sum
        n = cnt_live + fixed_cnt
        out = tf.where(n > 0, tot / np.maximum(n, 1.0), tf.zeros(n_win, tf.float64))
    n = cnt_live + fixed_cnt
    return tf.where(n > 0, out, tf.constant(-1.0, tf.float64) * tf.ones(n_win, tf.float64))


def np_logit(p):
    return _np_logit(p)


def window_logits(z, w, n_win, agg: str, wt=None, fixed_sum=None, fixed_cnt=None):
    """The gradient's path for window scores, in logit units: row logits ``z`` (the
    models' pre-softmax z1 - z0, which do not saturate where float32 probabilities reach
    exactly 1) credited to windows ``w``.

    * max: the window's largest row logit (logit is monotone, so this is logit of the max).
    * mean: logit of the weighted mean probability, with the window's fixed rows (their
      probability sum and count) included: log sum w sigma(z) - log sum w sigma(-z), by
      log-sum-exp, so it stays exact when every row is saturated.

    Windows with no row in ``w`` get 0 (they take no gradient)."""
    tf = _tf()
    z = tf.cast(z, tf.float64)
    w = np.asarray(w, np.int64)
    has = np.bincount(w, minlength=n_win) > 0
    if agg == "max":
        mx = tf.math.unsorted_segment_max(z, w, n_win)
        return tf.where(has, mx, tf.zeros(n_win, tf.float64))
    lw = np.log(np.asarray(wt if wt is not None else np.ones(len(w)), np.float64))

    def seg_lse(a, extra):
        m = tf.stop_gradient(tf.math.unsorted_segment_max(a, w, n_win))
        m = tf.where(has, m, tf.zeros_like(m))
        m = tf.maximum(m, extra)                    # extra: log of the fixed rows' part (or -inf)
        tot = tf.math.unsorted_segment_sum(tf.exp(a - tf.gather(m, w)), w, n_win) + tf.exp(extra - m)
        return tf.math.log(tot) + m

    fs = np.zeros(n_win) if fixed_sum is None else np.asarray(fixed_sum, np.float64)
    fc = np.zeros(n_win) if fixed_cnt is None else np.asarray(fixed_cnt, np.float64)
    with np.errstate(divide="ignore"):
        e_pos = tf.constant(np.log(np.maximum(fs, 0.0)), tf.float64)
        e_neg = tf.constant(np.log(np.maximum(fc - fs, 0.0)), tf.float64)
    la = seg_lse(lw - tf.nn.softplus(-z), e_pos)
    lb = seg_lse(lw - tf.nn.softplus(z), e_neg)
    return tf.where(has, la - lb, tf.zeros(n_win, tf.float64))
