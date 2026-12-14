"""
Orquestador de conexión BLE persistente, sincronización biométrica y gestor de watchfaces.
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from bleak import BleakClient

from .auth import DeviceCredentials, WatchFit3Session, resolve_ble_target
from .protocol import UUID_CHAR_READ
from .biometrics import (
    enable_biometric_sensors,
    fetch_battery,
    fetch_product_info,
    fetch_sleep_records,
    fetch_step_samples,
    fetch_today_totals,
)
from .db import WatchDB
from .watchfaces import (
    get_watchface_params,
    inspect_hwt,
    list_watchfaces,
    set_watchface_operation,
    upload_hwt,
)


class WatchManager:
    def __init__(self, base_dir: Path, address: Optional[str] = None) -> None:
        self.base_dir = base_dir
        self.creds_path = base_dir / "device_creds.json"
        self.address = address or self._resolve_default_address()
        self.watchfaces_dir = base_dir / "watchfaces"
        self.watchfaces_dir.mkdir(parents=True, exist_ok=True)
        self.db = WatchDB(base_dir / "watch_fit3.db")

        self._lock = asyncio.Lock()
        self._client: Optional[BleakClient] = None
        self._session: Optional[WatchFit3Session] = None
        self._listeners: set[Callable[[dict[str, Any]], Any]] = set()

        self.status: str = "disconnected"
        self.last_error: Optional[str] = None
        self.last_sync_at: Optional[str] = None
        self.wf_params: Optional[dict[str, Any]] = None
        self.upload_state: dict[str, Any] = {"active": False, "progress": 0, "message": "", "error": None}
        self.logs: list[str] = []

    def _resolve_default_address(self) -> str:
        env_addr = os.environ.get("WATCH_FIT3_ADDRESS", "").strip()
        if env_addr:
            return env_addr
        if self.creds_path.exists():
            try:
                data = json.loads(self.creds_path.read_text(encoding="utf-8"))
                if data.get("address"):
                    return str(data["address"])
            except Exception:
                pass
        return ""

    def add_listener(self, cb: Callable[[dict[str, Any]], Any]) -> None:
        self._listeners.add(cb)

    def remove_listener(self, cb: Callable[[dict[str, Any]], Any]) -> None:
        self._listeners.discard(cb)

    def _log(self, msg: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        line = f"[{stamp}] {msg}"
        self.logs.append(line)
        if len(self.logs) > 80:
            self.logs = self.logs[-80:]

    async def _broadcast(self) -> None:
        payload = self.get_state()
        for cb in list(self._listeners):
            try:
                res = cb(payload)
                if asyncio.iscoroutine(res):
                    await res
            except Exception:
                pass

    @property
    def is_connected(self) -> bool:
        return bool(self._client and self._client.is_connected and self._session and self._session.session_key)

    async def _ensure_connected(self) -> WatchFit3Session:
        if self.is_connected and self._session is not None:
            return self._session
        return await self._connect_unlocked()

    async def _connect_unlocked(self) -> WatchFit3Session:
        if not self.address:
            raise RuntimeError("Falta la MAC BLE del reloj. Definí WATCH_FIT3_ADDRESS o ejecutá pair_and_info.py --address AA:BB:CC:DD:EE:FF --fresh --setup.")
        await self._disconnect_unlocked()
        self.status = "connecting"
        self.last_error = None
        self._log(f"Conectando a {self.address}...")
        await self._broadcast()

        creds = DeviceCredentials.load_or_create(self.creds_path, self.address)
        session: Optional[WatchFit3Session] = None
        client: Optional[BleakClient] = None
        for attempt in range(2):
            target = await resolve_ble_target(self.address)
            candidate = BleakClient(target, timeout=20.0, winrt={"use_cached_services": False})
            try:
                await candidate.connect()
                if candidate.services.get_characteristic(UUID_CHAR_READ) is None:
                    try:
                        await candidate.disconnect()
                    except Exception:
                        pass
                    if attempt == 0:
                        self._log("Servicio FE86 no visible aún en Windows; reintentando conexión BLE...")
                        await self._broadcast()
                        await asyncio.sleep(1.5)
                        continue
                    raise RuntimeError(f"Characteristic {UUID_CHAR_READ} was not found!")

                sess = WatchFit3Session(candidate, creds, log_fn=self._log)
                await sess.start()
                await sess.authenticate(self.creds_path, force_fresh=False)
                client = candidate
                session = sess
                break
            except TimeoutError:
                try:
                    await candidate.disconnect()
                except Exception:
                    pass
                if attempt == 0:
                    self._log("Timeout en conexión/handshake BLE; reintentando...")
                    await self._broadcast()
                    await asyncio.sleep(2.0)
                    continue
                raise

        assert client is not None and session is not None

        self._client = client
        self._session = session
        self.status = "connected"
        self._log("Conexión cifrada activa.")
        await self._broadcast()
        return session

    async def _disconnect_unlocked(self) -> None:
        if self._client is not None:
            try:
                await self._client.disconnect()
            except Exception:
                pass
        self._client = None
        self._session = None
        self.status = "disconnected"

    async def connect(self) -> dict[str, Any]:
        async with self._lock:
            try:
                await self._connect_unlocked()
            except Exception as exc:
                self.last_error = str(exc)
                self.status = "disconnected"
                self._log(f"Error de conexión: {exc}")
                await self._broadcast()
                raise
        return self.get_state()

    async def disconnect(self) -> dict[str, Any]:
        async with self._lock:
            await self._disconnect_unlocked()
            self._log("Desconectado del reloj.")
            await self._broadcast()
        return self.get_state()

    async def sync_all(self, hours_back: int = 24) -> dict[str, Any]:
        async with self._lock:
            try:
                session = await self._ensure_connected()
                info = await fetch_product_info(session)
                battery = await fetch_battery(session)
                self.db.save_snapshot(
                    battery=battery,
                    model=info.get("model", "Watch Fit 3"),
                    firmware=info.get("firmware", ""),
                    serial=info.get("serial", ""),
                    mac=info.get("mac", self.address),
                )

                totals = await fetch_today_totals(session)
                self.db.save_daily_totals(
                    steps=totals["steps"],
                    calories=totals["calories"],
                    distance_m=totals["distance_m"],
                    heart_rate_last=totals["heart_rate_last"],
                )

                samples = await fetch_step_samples(session, hours_back=hours_back)
                self.db.upsert_minute_samples(samples)

                sleep_recs = await fetch_sleep_records(session, hours_back=hours_back)
                self.db.upsert_sleep_records(sleep_recs)

                self.wf_params = await get_watchface_params(session)
                wfs = await list_watchfaces(session)
                self.db.replace_watchfaces(wfs)

                self.last_sync_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.last_error = None
                self._log(
                    f"Sync OK: {totals['steps']} pasos, {totals['calories']} kcal, "
                    f"bat={battery}%, muestras={len(samples)}, esferas={len(wfs)}"
                )
            except Exception as exc:
                self.last_error = str(exc)
                self._log(f"Error en sync: {exc}")
                await self._disconnect_unlocked()
                raise
            finally:
                await self._broadcast()
        return self.get_state()

    async def set_sensors(
        self, continuous_hr: bool, realtime_hr: bool, auto_spo2: bool, trusleep: bool
    ) -> dict[str, bool]:
        async with self._lock:
            session = await self._ensure_connected()
            res = await enable_biometric_sensors(
                session,
                continuous_hr=continuous_hr,
                realtime_hr=realtime_hr,
                auto_spo2=auto_spo2,
                trusleep=trusleep,
            )
            self._log(f"Sensores actualizados: {res}")
            await self._broadcast()
            return res

    async def activate_watchface(self, file_name: str, version: str) -> dict[str, Any]:
        async with self._lock:
            session = await self._ensure_connected()
            code = await set_watchface_operation(session, file_name, version, operation=1)
            self._log(f"Watchface {file_name}_{version} activada (code={code})")
            wfs = await list_watchfaces(session)
            self.db.replace_watchfaces(wfs)
            await self._broadcast()
            return {"code": code, "state": self.get_state()}

    async def delete_watchface(self, file_name: str, version: str) -> dict[str, Any]:
        async with self._lock:
            session = await self._ensure_connected()
            code = await set_watchface_operation(session, file_name, version, operation=2)
            self._log(f"Watchface {file_name}_{version} eliminada (code={code})")
            wfs = await list_watchfaces(session)
            self.db.replace_watchfaces(wfs)
            await self._broadcast()
            return {"code": code, "state": self.get_state()}

    async def install_hwt_file(self, hwt_path: Path) -> dict[str, Any]:
        async with self._lock:
            session = await self._ensure_connected()
            self.upload_state = {"active": True, "progress": 0, "message": "Iniciando...", "error": None}
            await self._broadcast()

            loop = asyncio.get_running_loop()
            last_emit = [0.0, -1]

            def _progress(pct: int, msg: str) -> None:
                import time as _time

                self.upload_state = {"active": True, "progress": pct, "message": msg, "error": None}
                now = _time.monotonic()
                if pct in (0, 100) or pct != last_emit[1] or (now - last_emit[0]) >= 0.3:
                    last_emit[0] = now
                    last_emit[1] = pct
                    self._log(msg)
                    loop.create_task(self._broadcast())

            try:
                res = await upload_hwt(session, hwt_path, progress_cb=_progress)
                self.upload_state = {
                    "active": False,
                    "progress": 100,
                    "message": f"Instalada OK: {res['watchface_id']}_{res['version']}",
                    "error": None,
                }
                wfs = await list_watchfaces(session)
                self.db.replace_watchfaces(wfs)
                await self._broadcast()
                return res
            except Exception as exc:
                self.upload_state = {"active": False, "progress": 0, "message": "", "error": str(exc)}
                self._log(f"Error subiendo .hwt: {exc}")
                await self._broadcast()
                raise

    def list_local_hwt(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for p in sorted(self.watchfaces_dir.glob("*.hwt")):
            try:
                items.append(inspect_hwt(p))
            except Exception as exc:
                items.append({"filename": p.name, "size_bytes": p.stat().st_size, "error": str(exc)})
        return items

    def get_state(self) -> dict[str, Any]:
        db_state = self.db.get_dashboard_state()
        return {
            "connection": {
                "status": self.status,
                "connected": self.is_connected,
                "address": self.address,
                "last_sync_at": self.last_sync_at,
                "last_error": self.last_error,
            },
            "watchface_params": self.wf_params,
            "upload": self.upload_state,
            "local_hwt": self.list_local_hwt(),
            "logs": self.logs[-30:],
            **db_state,
        }
