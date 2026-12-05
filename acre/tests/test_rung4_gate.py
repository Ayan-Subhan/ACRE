"""The standalone rung 4 (src/acre/rung4.py) must reproduce, window by window, the rung 4
verdicts stored by the black-box sweep's clean setting (scripts/33, pad0_slow1_split0), which
were made by scripts/31's Rules. Skipped when the saved outputs are not present."""
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from acre.rung4 import Rung4, metrics  # noqa: E402

WIN = ROOT / "data" / "processed" / "gotham" / "windows_rung1.parquet"
VIEWS = ROOT / "artifacts" / "models" / "gotham_views_firstplan"
REAL = ROOT / "artifacts" / "adversarial_gotham_real"

pytestmark = pytest.mark.skipif(not WIN.exists() or not VIEWS.exists() or not REAL.exists(),
                                reason="saved Gotham outputs not present")


@pytest.fixture(scope="module")
def W():
    return pd.read_parquet(WIN, columns=["device", "meta_host", "window", "y", "label", "fold", "late"])


@pytest.mark.parametrize("fold", [0, 1, 2, 3])
@pytest.mark.parametrize("seed", [42, 7, 2026])
def test_matches_stored_rung4(W, fold, seed):
    z = dict(np.load(VIEWS / f"fold{fold}_seed{seed}.npz"))
    r = Rung4(z, W, fold, seed)
    out = r.decide_z(z, r.te)[0]
    stored = pd.read_parquet(REAL / f"fold{fold}_pad0_slow1_split0_alerts.parquet")
    assert len(stored) == len(r.te)
    assert (stored["window"].to_numpy() == W["window"].to_numpy()[r.te]).all()
    np.testing.assert_array_equal(out, stored[f"rung4_s{seed}"].to_numpy())


def test_fold0_seed42_totals(W):
    z = dict(np.load(VIEWS / "fold0_seed42.npz"))
    r = Rung4(z, W, 0, 42)
    out = r.decide_z(z, r.te)[0]
    m = metrics(W["y"].to_numpy()[r.te], out)
    assert (m["outcomes"]["pass"], m["outcomes"]["alert"], m["outcomes"]["suspected evasion"]) == (8953, 1172, 168)
