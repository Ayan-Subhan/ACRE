"""Smoke test for a running ACRE demo server (CI's container, or the deployed web app).

Waits for the server to finish loading its models, checks the API, then runs test case 4 through
the live models and checks the detector flags 136 of its 138 C2 windows, exactly as offline.
Standard library only.

  python deploy/smoke_test.py http://127.0.0.1:7860 [--wait 900]
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request


def call(base, path, method="GET", timeout=30):
    req = urllib.request.Request(base.rstrip("/") + path, method=method, data=b"" if method == "POST" else None)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, json.loads(r.read() or b"null")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--wait", type=int, default=900, help="seconds to wait for the server to come up")
    ap.add_argument("--case-timeout", type=int, default=300)
    ap.add_argument("--version", help="wait until /api/version reports this commit (a fresh deploy)")
    a = ap.parse_args()

    t0 = time.time()
    while True:
        try:
            status, cases = call(a.url, "/api/cases")
            live = not a.version or (call(a.url, "/api/version")[1] or {}).get("commit") == a.version
            if status == 200 and len(cases) == 5 and live:
                break
        except (urllib.error.URLError, ConnectionError, TimeoutError, json.JSONDecodeError):
            pass
        if time.time() - t0 > a.wait:
            print(f"server not up after {a.wait} s", file=sys.stderr)
            return 1
        time.sleep(5)
    print(f"up after {time.time() - t0:.0f} s{' at ' + a.version[:7] if a.version else ''}: "
          f"{[c['name'] for c in cases]}")
    assert all(c["available"] for c in cases), "a test case has no data"

    _, dash = call(a.url, "/api/dashboard")
    for key in ("models", "outcomes", "by_class", "slowdown", "under_attack", "evasions", "headline"):
        assert dash.get(key), f"dashboard is missing {key}"
    print(f"dashboard ok: balanced accuracy {dash['headline']['balanced_accuracy']}")

    # case 4 through the live models; retry if a visitor is running another case
    t0 = time.time()
    while True:
        try:
            call(a.url, "/api/cases/4/run", "POST")
            break
        except urllib.error.HTTPError as e:
            if e.code != 409 or time.time() - t0 > a.case_timeout:
                raise
            time.sleep(5)
    started = time.time()
    while True:
        time.sleep(3)
        _, st = call(a.url, "/api/state")
        res = st["results"].get("4")
        if st["mode"] == "idle" and res and res["finished_at"] >= started:
            break
        if time.time() - started > a.case_timeout:
            print("case 4 did not finish", file=sys.stderr)
            return 1
    print(f"case 4: {res['unit_detected']} of {res['unit_windows']} C2 windows flagged, "
          f"{res['flows_scored']} flows scored live in {res['model_seconds']} s, "
          f"{res['offline_differences']} differences from offline")
    assert (res["unit_detected"], res["unit_windows"]) == (136, 138), "case 4 result changed"
    assert res["offline_differences"] == 0, "live verdicts differ from the offline pipeline"
    print("smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
