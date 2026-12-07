"""The ACRE demo server: the live rung 4 console over a WebSocket (the three view models run on
every minute of traffic), the test cases, and the dashboard's data. Run from acre/:

    ..\\.venv\\Scripts\\python.exe -m uvicorn web.server.app:app --port 8000

ACRE_TICK sets the seconds per tick (default 1).
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import dashboard
from .engine import ACRE, Engine

DIST = os.path.join(ACRE, "web", "client", "dist")


class Hub:
    def __init__(self):
        self.clients: set[WebSocket] = set()

    async def send(self, msgs):
        if not msgs or not self.clients:
            return
        text = json.dumps(msgs)
        dead = []
        for ws in list(self.clients):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    # loads the LightGBM, Transformer and GNN models (about 20 s)
    app.state.engine = await asyncio.to_thread(Engine, float(os.environ.get("ACRE_TICK", "1")))
    app.state.hub = Hub()
    app.state.dash = None

    async def loop():
        eng, hub = app.state.engine, app.state.hub
        nxt = time.monotonic()
        while True:
            # the models run off the event loop, so the console stays responsive
            await hub.send(await asyncio.to_thread(eng.step))
            nxt = max(nxt + eng.tick, time.monotonic())
            await asyncio.sleep(max(0.0, nxt - time.monotonic()))

    task = asyncio.create_task(loop())
    yield
    task.cancel()


app = FastAPI(title="ACRE demo", lifespan=lifespan)


@app.get("/api/version")
def version():
    """The git commit this server was deployed from (web/BUILD, written by deploy/space/push.py)."""
    p = os.path.join(ACRE, "web", "BUILD")
    return {"commit": open(p, encoding="utf-8").read().strip() if os.path.exists(p) else None}


@app.get("/api/state")
def state():
    return app.state.engine.state()


@app.get("/api/cases")
def cases():
    return app.state.engine.case_list()


@app.post("/api/cases/{cid}/run", status_code=202)
def run_case(cid: int):
    try:
        return app.state.engine.start_case(cid)
    except KeyError:
        raise HTTPException(404, "no such test case")
    except RuntimeError:
        raise HTTPException(409, "a test case is already running")


@app.get("/api/dashboard")
def dash():
    if app.state.dash is None:
        app.state.dash = dashboard.build()
    return app.state.dash


@app.websocket("/ws/console")
async def console(ws: WebSocket):
    await ws.accept()
    eng, hub = app.state.engine, app.state.hub
    await ws.send_text(json.dumps([{"type": "hello", "state": eng.state(), "at": time.time()}] + list(eng.history)[-60:]))
    hub.clients.add(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        hub.clients.discard(ws)


if os.path.isdir(DIST):
    app.mount("/assets", StaticFiles(directory=os.path.join(DIST, "assets")), name="assets")

    @app.get("/{path:path}")
    def spa(path: str):
        f = os.path.join(DIST, path)
        if path and os.path.isfile(f):
            return FileResponse(f)
        return FileResponse(os.path.join(DIST, "index.html"))
else:
    @app.get("/")
    def root():
        return JSONResponse({"detail": "client not built; run npm run build in web/client"})
