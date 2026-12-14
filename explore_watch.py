"""
Exploración en vivo de Watchfaces (0x27) y Biométricos (0x07) en Huawei Watch Fit 3.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from datetime import datetime, timedelta
from pathlib import Path

from bleak import BleakClient

from huawei_fit3.auth import DeviceCredentials, WatchFit3Session, resolve_ble_target
from huawei_fit3.protocol import Command, TLV


def print_tlvs(cmd: Command, indent: int = 2) -> None:
    pad = " " * indent
    for tlv in cmd.tlvs:
        extra = ""
        if 1 <= len(tlv.value) <= 8:
            extra += f" | int={tlv.as_int()}"
        if tlv.value:
            try:
                txt = tlv.value.decode("utf-8")
                if txt and all(32 <= ord(c) < 127 or c == "\x00" for c in txt):
                    extra += f" | str={txt.rstrip(chr(0))!r}"
            except UnicodeDecodeError:
                pass
        print(f"{pad}tag={tlv.tag} (0x{tlv.tag:02X}) len={len(tlv.value)} hex={tlv.value.hex()}{extra}")
        if tlv.tag & 0x80 and tlv.value:
            try:
                print_tlvs(tlv.as_command(), indent + 4)
            except Exception:
                pass


async def run(address: str) -> int:
    creds_path = Path(__file__).parent / "device_creds.json"
    if not address and creds_path.exists():
        address = json.loads(creds_path.read_text(encoding="utf-8")).get("address", "")
    if not address:
        raise SystemExit("Indicá --address AA:BB:CC:DD:EE:FF o generá device_creds.json primero.")
    creds = DeviceCredentials.load_or_create(creds_path, address)
    target = await resolve_ble_target(address)

    async with BleakClient(target, timeout=20.0) as client:
        session = WatchFit3Session(client, creds)
        await session.start()
        await session.authenticate(creds_path, force_fresh=False)

        print("\n=== 1. WatchfaceParams (0x27, 0x01) ===")
        wf_params_req = Command([TLV(t) for t in (0x01, 0x02, 0x03, 0x04, 0x05, 0x0E, 0x0F)])
        wf_params = await session.request(0x27, 0x01, wf_params_req, encrypt=True)
        print_tlvs(wf_params.command)

        print("\n=== 2. DeviceWatchInfo (0x27, 0x02) - Esferas instaladas ===")
        wf_list_req = Command([TLV(0x01), TLV(0x06, b"\x03")])
        wf_list = await session.request(0x27, 0x02, wf_list_req, encrypt=True)
        print_tlvs(wf_list.command)

        print("\n=== 3. TodayTotals (0x07, 0x03) ===")
        tot = await session.request(0x07, 0x03, Command([TLV(0x01)]), encrypt=True)
        print_tlvs(tot.command)

        now = int(datetime.now().timestamp())
        start = int((datetime.now() - timedelta(hours=12)).timestamp())

        print("\n=== 4. Step/HR/SpO2 MessageCount (0x07, 0x0A) ===")
        cnt_req = Command([TLV(0x81), TLV(0x03, start.to_bytes(4, "big")), TLV(0x04, now.to_bytes(4, "big"))])
        cnt_resp = await session.request(0x07, 0x0A, cnt_req, encrypt=True)
        print_tlvs(cnt_resp.command)

        print("\n=== 5. Sleep MessageCount (0x07, 0x0C) ===")
        scnt_req = Command([TLV(0x81), TLV(0x03, start.to_bytes(4, "big")), TLV(0x04, now.to_bytes(4, "big"))])
        scnt_resp = await session.request(0x07, 0x0C, scnt_req, encrypt=True)
        print_tlvs(scnt_resp.command)

    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Explora watchfaces y biométricos del Watch Fit 3")
    p.add_argument("--address", default="", help="MAC BLE del reloj (opcional si existe device_creds.json)")
    raise SystemExit(asyncio.run(run(p.parse_args().address)))
