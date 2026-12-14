"""
Servidor FastAPI + WebSocket para el dashboard local en Windows de Huawei Watch Fit 3.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .manager import WatchManager

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Huawei Watch Fit 3 Windows Companion")
manager = WatchManager(BASE_DIR)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class SensorPayload(BaseModel):
    continuous_hr: bool = True
    realtime_hr: bool = True
    auto_spo2: bool = True
    trusleep: bool = True


class WatchfaceOpPayload(BaseModel):
    file_name: str
    version: str


class LocalHwtPayload(BaseModel):
    filename: str


@app.get("/", response_class=HTMLResponse)
async def index() -> HTMLResponse:
    return HTMLResponse((STATIC_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/state")
async def get_state() -> dict[str, Any]:
    return manager.get_state()


@app.post("/api/connect")
async def api_connect() -> dict[str, Any]:
    try:
        return await manager.connect()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/disconnect")
async def api_disconnect() -> dict[str, Any]:
    return await manager.disconnect()


@app.post("/api/sync")
async def api_sync(hours_back: int = 24) -> dict[str, Any]:
    try:
        return await manager.sync_all(hours_back=hours_back)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/sensors")
async def api_sensors(payload: SensorPayload) -> dict[str, Any]:
    try:
        res = await manager.set_sensors(
            continuous_hr=payload.continuous_hr,
            realtime_hr=payload.realtime_hr,
            auto_spo2=payload.auto_spo2,
            trusleep=payload.trusleep,
        )
        return {"ok": True, "results": res}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/watchfaces/activate")
async def api_activate_wf(payload: WatchfaceOpPayload) -> dict[str, Any]:
    try:
        return await manager.activate_watchface(payload.file_name, payload.version)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/watchfaces/delete")
async def api_delete_wf(payload: WatchfaceOpPayload) -> dict[str, Any]:
    try:
        return await manager.delete_watchface(payload.file_name, payload.version)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/watchfaces/upload-local")
async def api_upload_local_hwt(payload: LocalHwtPayload) -> dict[str, Any]:
    target = (manager.watchfaces_dir / Path(payload.filename).name).resolve()
    if not target.exists() or target.parent != manager.watchfaces_dir.resolve():
        raise HTTPException(status_code=404, detail="Archivo .hwt no encontrado")
    try:
        res = await manager.install_hwt_file(target)
        return {"ok": True, "result": res}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/watchfaces/upload-file")
async def api_upload_file_hwt(file: UploadFile = File(...)) -> dict[str, Any]:
    if not file.filename or not file.filename.lower().endswith(".hwt"):
        raise HTTPException(status_code=400, detail="El archivo debe tener extensión .hwt")
    safe_name = Path(file.filename).name
    dest = manager.watchfaces_dir / safe_name
    dest.write_bytes(await file.read())
    try:
        res = await manager.install_hwt_file(dest)
        return {"ok": True, "result": res}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket) -> None:
    await ws.accept()

    async def _send(state: dict[str, Any]) -> None:
        await ws.send_json(state)

    manager.add_listener(_send)
    try:
        await ws.send_json(manager.get_state())
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        manager.remove_listener(_send)
