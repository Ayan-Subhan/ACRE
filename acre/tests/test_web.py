"""The demo server (web/server): the console stream with the three models running live, a test
case run end to end, and the dashboard data. Needs the Gotham data, the saved models and
artifacts/demo; skipped when they are absent. Loading the models takes about 20 s."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
pytest.importorskip("fastapi")
pytestmark = pytest.mark.skipif(not (ROOT / "artifacts" / "demo" / "case_1.npz").exists(),
                                reason="demo cases not built (scripts/38_gotham_demo_cases.py)")

os.environ["ACRE_TICK"] = "0.01"
from fastapi.testclient import TestClient  # noqa: E402

from web.server.app import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _until(ws, kind, limit=2000, case=None, after=0.0):
    for _ in range(limit):
        for m in json.loads(ws.receive_text()):
            if m["type"] == kind and (case is None or m.get("case") == case) and m.get("at", 0) >= after:
                return m
    raise AssertionError(f"no {kind} message")


def test_console_idle_until_a_case_runs(client):
    with client.websocket_connect("/ws/console") as ws:
        first = json.loads(ws.receive_text())
        assert first[0]["type"] == "hello" and first[0]["state"]["mode"] == "idle"
        for _ in range(5):                    # only heartbeats: no traffic, no model runs
            assert all(m["type"] == "idle" for m in json.loads(ws.receive_text()))


def test_cases_listed_and_verified(client):
    cases = client.get("/api/cases").json()
    assert [c["id"] for c in cases] == [1, 2, 3, 4, 5]
    for c in cases:
        assert c["available"], c["name"]
        assert all(c["info"][k] for k in ("what", "how", "watch"))
        assert "—" not in json.dumps(c)          # no em dashes in the copy


@pytest.mark.parametrize("cid,unit,detected", [(1, 0, 0), (5, 142, 0), (4, 138, 136)])
def test_case_run(client, cid, unit, detected):
    deadline = time.time() + 5
    while client.get("/api/state").json()["mode"] != "idle" and time.time() < deadline:
        time.sleep(0.02)
    with client.websocket_connect("/ws/console") as ws:
        t0 = time.time()
        r = client.post(f"/api/cases/{cid}/run")
        assert r.status_code == 202
        assert client.post(f"/api/cases/{cid}/run").status_code == 409
        tick = _until(ws, "tick", case=cid, after=t0)
        assert set(tick["counts"]) == {"pass", "alert", "evasion"}
        assert tick["windows"] == sum(tick["counts"].values())
        # the models ran on these minutes: the GNN saw at least their own nodes
        assert tick["models"]["graph_nodes"] >= tick["windows"]
        end = _until(ws, "case_end", case=cid, after=t0)
    res = end["result"]
    assert res["case"] == cid
    assert res["offline_differences"] == 0          # live models give the offline verdicts
    assert (res["unit_windows"], res["unit_detected"]) == (unit, detected)
    assert 0 <= res["accuracy"] <= 1 and 0 <= res["fpr"] <= 1
    assert (res["recall"] is None) == (res["attack_windows"] == 0)


def test_dashboard(client):
    d = client.get("/api/dashboard").json()
    for k in ("models", "outcomes", "by_class", "slowdown", "under_attack", "evasions", "headline"):
        assert d[k], k
    assert d["headline"]["balanced_accuracy"] == pytest.approx(98.14, abs=0.01)
    assert d["evasions"]["attacks"] == 31
