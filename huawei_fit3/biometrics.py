"""
Lectura de métricas biométricas y configuración de sensores para Huawei Watch Fit 3.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from .auth import WatchFit3Session
from .protocol import TLV, Command, UUID_CHAR_BATTERY


MOTION_TYPES = {
    1: "walking",
    2: "running",
    3: "climbing",
    4: "cycling",
    6: "shallow_sleep",
    7: "deep_sleep",
}


async def fetch_product_info(session: WatchFit3Session) -> dict[str, Any]:
    resp = await session.request(0x01, 0x07, Command([TLV(i) for i in range(1, 14)]), encrypt=True)
    cmd = resp.command
    return {
        "bt_version": cmd.get(1).as_str() if 1 in cmd else "",
        "hardware": cmd.get(3).as_str() if 3 in cmd else "",
        "mac": cmd.get(5).as_str() if 5 in cmd else session.creds.address,
        "firmware": cmd.get(7).as_str() if 7 in cmd else "",
        "serial": cmd.get(9).as_str() if 9 in cmd else "",
        "model": cmd.get(10).as_str() if 10 in cmd else "HUAWEI WATCH FIT 3",
        "os_version": cmd.get(38).as_str() if 38 in cmd else "",
    }


async def fetch_battery(session: WatchFit3Session) -> int | None:
    try:
        resp = await session.request(0x01, 0x08, Command([TLV(0x01)]), encrypt=True, timeout=4.0)
        if 1 in resp.command:
            return resp.command.get(1).as_int()
    except Exception:
        pass
    try:
        raw = await session.client.read_gatt_char(UUID_CHAR_BATTERY)
        return int(raw[0])
    except Exception:
        return None


async def enable_biometric_sensors(
    session: WatchFit3Session,
    continuous_hr: bool = True,
    realtime_hr: bool = True,
    auto_spo2: bool = True,
    trusleep: bool = True,
) -> dict[str, bool]:
    results: dict[str, bool] = {}
    toggles = [
        ("trusleep", 0x16, trusleep),
        ("continuous_hr", 0x17, continuous_hr),
        ("realtime_hr", 0x1C, realtime_hr),
        ("auto_spo2", 0x24, auto_spo2),
    ]
    for name, cmd_id, enabled in toggles:
        try:
            resp = await session.request(
                0x07, cmd_id, Command([TLV(0x01, b"\x01" if enabled else b"\x00")]), encrypt=True, timeout=3.0
            )
            rc = resp.command.result_code()
            results[name] = rc in (None, 100000)
        except Exception:
            results[name] = False
    return results


async def fetch_today_totals(session: WatchFit3Session) -> dict[str, Any]:
    resp = await session.request(0x07, 0x03, Command([TLV(0x01)]), encrypt=True)
    container = resp.command.get(0x81)
    if not container:
        return {"steps": 0, "calories": 0, "distance_m": 0, "heart_rate_last": None, "activities": []}

    inner = container.as_command()
    total_calories = inner.get(0x02).as_int() if 0x02 in inner else 0
    hr_last = None
    if 0x09 in inner and len(inner.get(0x09).value) >= 1:
        val = inner.get(0x09).value[-1]
        if val > 0:
            hr_last = val

    total_steps = 0
    total_distance = 0
    activities: list[dict[str, Any]] = []
    for act_tlv in inner.get_all(0x83):
        ac = act_tlv.as_command()
        mtype = ac.get(0x04).as_int() if 0x04 in ac else 0
        steps = ac.get(0x05).as_int() if 0x05 in ac else 0
        cals = ac.get(0x06).as_int() if 0x06 in ac else 0
        dist = ac.get(0x07).as_int() if 0x07 in ac else 0
        mins = ac.get(0x08).as_int() if 0x08 in ac else 0
        if mtype in (1, 2, 3, 4):
            total_steps += steps
            total_distance += dist
        activities.append(
            {
                "type": MOTION_TYPES.get(mtype, f"type_{mtype}"),
                "steps": steps,
                "calories": cals,
                "distance_m": dist,
                "minutes": mins,
            }
        )

    return {
        "steps": total_steps,
        "calories": total_calories,
        "distance_m": total_distance,
        "heart_rate_last": hr_last,
        "activities": activities,
    }


def _parse_step_payload(raw: bytes) -> dict[str, int | None]:
    out: dict[str, int | None] = {
        "steps": None,
        "calories": None,
        "distance_m": None,
        "heart_rate": None,
        "spo2": None,
        "resting_hr": None,
    }
    if not raw:
        return out
    pos = 0
    bm1 = raw[pos]
    pos += 1
    bm2 = 0
    if bm1 & 0x80:
        if pos >= len(raw):
            return out
        bm2 = raw[pos]
        pos += 1

    single_byte_bm1 = {0x20, 0x40}
    for bit in (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40):
        if bm1 & bit:
            if bit in single_byte_bm1:
                if pos >= len(raw):
                    return out
                val = raw[pos]
                pos += 1
            else:
                if pos + 1 >= len(raw):
                    return out
                val = int.from_bytes(raw[pos : pos + 2], "big")
                pos += 2
            if bit == 0x02:
                out["steps"] = val
            elif bit == 0x04:
                out["calories"] = val
            elif bit == 0x08:
                out["distance_m"] = val
            elif bit == 0x40 and val > 0:
                out["heart_rate"] = val

    if bm2:
        for bit in (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80):
            if bm2 & bit:
                if pos >= len(raw):
                    return out
                val = raw[pos]
                pos += 1
                if bit == 0x01 and val > 0:
                    out["spo2"] = val
                elif bit == 0x02 and val > 0:
                    out["resting_hr"] = val
    return out


async def fetch_step_samples(session: WatchFit3Session, hours_back: int = 24) -> list[dict[str, Any]]:
    end_ts = int(datetime.now().timestamp())
    start_ts = int((datetime.now() - timedelta(hours=hours_back)).timestamp())

    cnt_req = Command([TLV(0x81), TLV(0x03, start_ts.to_bytes(4, "big")), TLV(0x04, end_ts.to_bytes(4, "big"))])
    cnt_resp = await session.request(0x07, 0x0A, cnt_req, encrypt=True)
    c81 = cnt_resp.command.get(0x81)
    if not c81 or 0x02 not in c81.as_command():
        return []
    count = c81.as_command().get(0x02).as_int()
    if count <= 0:
        return []

    samples: list[dict[str, Any]] = []
    for idx in range(count):
        req = Command([TLV(0x81, Command([TLV(0x02, idx.to_bytes(2, "big"))]).to_bytes())])
        resp = await session.request(0x07, 0x0B, req, encrypt=True, timeout=6.0)
        r81 = resp.command.get(0x81)
        if not r81:
            continue
        inner = r81.as_command()
        base_ts = inner.get(0x03).as_int() if 0x03 in inner else 0
        for sub in inner.get_all(0x84):
            sc = sub.as_command()
            offset_min = sc.get(0x05).as_int() if 0x05 in sc else 0
            data = sc.get(0x06).value if 0x06 in sc else b""
            parsed = _parse_step_payload(data)
            samples.append({"ts": base_ts + 60 * offset_min, **parsed})
    return samples


async def fetch_sleep_records(session: WatchFit3Session, hours_back: int = 24) -> list[dict[str, int]]:
    end_ts = int(datetime.now().timestamp())
    start_ts = int((datetime.now() - timedelta(hours=hours_back)).timestamp())

    cnt_req = Command([TLV(0x81), TLV(0x03, start_ts.to_bytes(4, "big")), TLV(0x04, end_ts.to_bytes(4, "big"))])
    cnt_resp = await session.request(0x07, 0x0C, cnt_req, encrypt=True)
    c81 = cnt_resp.command.get(0x81)
    if not c81 or 0x02 not in c81.as_command():
        return []
    count = c81.as_command().get(0x02).as_int()
    if count <= 0:
        return []

    records: list[dict[str, int]] = []
    for idx in range(count):
        req = Command([TLV(0x81, Command([TLV(0x02, idx.to_bytes(2, "big"))]).to_bytes())])
        resp = await session.request(0x07, 0x0D, req, encrypt=True, timeout=6.0)
        r81 = resp.command.get(0x81)
        if not r81:
            continue
        inner = r81.as_command()
        for sub in inner.get_all(0x83):
            sc = sub.as_command()
            stype = sc.get(0x04).as_int() if 0x04 in sc else 0
            ts_bytes = sc.get(0x05).value if 0x05 in sc else b""
            if len(ts_bytes) >= 4:
                ts = int.from_bytes(ts_bytes[:4], "big")
                records.append({"ts": ts, "sleep_type": stype})
    return records
