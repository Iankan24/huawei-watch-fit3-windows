"""
Prueba completa de emparejamiento HiChain3 + lectura cifrada inicial del Huawei Watch Fit 3:
  - LinkParams -> DeviceStatus -> SecurityNegotiation -> PinCode -> HiChain Auth & Bind
  - Lectura de ProductInfo (0x01, 0x07), BatteryLevel (0x01, 0x08) y TodayTotals (0x07, 0x03)
"""

from __future__ import annotations

import argparse
import asyncio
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


async def try_req(session: WatchFit3Session, svc: int, cmd_id: int, cmd: Command, label: str, timeout: float = 3.0) -> None:
    print(f"\n=== {label} (0x{svc:02X}, 0x{cmd_id:02X}) ===")
    try:
        resp = await session.request(svc, cmd_id, cmd, encrypt=True, timeout=timeout)
        print_tlvs(resp.command)
    except TimeoutError:
        print(f"  (timeout / sin respuesta)")


async def handle_unsolicited(session: WatchFit3Session) -> None:
    while not session.unsolicited_queue.empty():
        pkt = session.unsolicited_queue.get_nowait()
        print(f"\n[Unsolicited] (0x{pkt.service_id:02X}, 0x{pkt.command_id:02X})")
        print_tlvs(pkt.command)

        if pkt.service_id == 0x01 and pkt.command_id == 0x10:
            if len(pkt.command.tlvs) == 1 and pkt.command.tlvs[0].tag == 0x7F:
                continue
            reply = Command()
            for t in pkt.command.tlvs:
                tag = t.tag
                if tag in (0x00, 0x0F):
                    continue
                elif tag in (0x02, 0x04, 0x15):
                    reply.add(tag, b"")
                elif tag == 0x08:
                    reply.add(tag, b"14")
                elif tag == 0x11:
                    reply.add(tag, (1600103320).to_bytes(4, "big"))
                else:
                    reply.add(tag, b"\x00")
            await try_req(session, 0x01, 0x10, reply, "PhoneInfoReply", timeout=2.0)


async def send_setup_completion(session: WatchFit3Session) -> None:
    import time
    from datetime import datetime

    now = datetime.now().astimezone()
    ts = int(now.timestamp())
    utc_offset_s = int(now.utcoffset().total_seconds()) if now.utcoffset() else 0
    abs_h = abs(utc_offset_s) // 3600
    offset_hour = (abs_h + 128) if utc_offset_s < 0 else abs_h
    offset_min = (abs(utc_offset_s) // 60) % 60
    zone_bytes = bytes([offset_hour, offset_min])
    tz_id = b"America/Argentina/Buenos_Aires"

    # 1. Capacidades y servicios soportados
    known_services = bytes([
        0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
        0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1D, 0x20,
        0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B, 0x2D, 0x2E,
        0x30, 0x32, 0x33, 0x34, 0x35,
    ])
    await try_req(session, 0x01, 0x02, Command([TLV(0x01, known_services)]), "SupportedServices")
    await try_req(session, 0x01, 0x37, Command([TLV(0x01)]), "ExpandCapability")
    await try_req(session, 0x01, 0x31, Command([TLV(i) for i in range(1, 7)]), "SettingRelated")

    # 2. Tiempo y zona horaria
    await try_req(session, 0x01, 0x05, Command([TLV(0x01, ts.to_bytes(4, "big")), TLV(0x02, zone_bytes)]), "SetTime")
    await try_req(
        session, 0x01, 0x32,
        Command([TLV(0x01, ts.to_bytes(4, "big")), TLV(0x02, zone_bytes), TLV(0x03, tz_id)]),
        "SetTimeZoneId",
    )

    # 3. Cuenta extendida, país e idioma
    await try_req(session, 0x1A, 0x05, Command([TLV(0x01, b"\x00"), TLV(0x03, b"\x01")]), "SendExtendedAccount")
    await try_req(session, 0x1A, 0x0A, Command([TLV(0x01, b"AR"), TLV(0x02, b"\x05")]), "SendCountryCode")
    await try_req(session, 0x0C, 0x01, Command([TLV(0x01, b"es-AR"), TLV(0x02, b"\x00")]), "SetLanguageSetting")

    # 4. Acuerdos, capacidades inversas, SetupDeviceStatus y ConnectStatus
    ms_ts = str(int(time.time() * 1000)).encode("utf-8")
    ag_list = Command()
    for name in (b"software_update_service_statement", b"device_information_management", b"user_license_agreement"):
        item = Command([TLV(0x03, name), TLV(0x04, b"\x01"), TLV(0x05, b"20230508-20230508-0-0"), TLV(0x06, ms_ts)])
        ag_list.add(0x82, item.to_bytes())
    await try_req(session, 0x01, 0x30, Command([TLV(0x81, ag_list.to_bytes())]), "AcceptAgreement")
    await try_req(session, 0x01, 0x3F, Command([TLV(0x01, bytes.fromhex("FDF733FA2937"))]), "ReverseCapabilities")
    await try_req(
        session, 0x01, 0x3E, Command([TLV(0x01, b"\x01"), TLV(0x02, b"Windows-PC"), TLV(0x03, b"\x00")]),
        "SetUpDeviceStatus", timeout=0.5
    )
    await try_req(session, 0x01, 0x35, Command([TLV(0x01, b"\x01")]), "ConnectStatus")

    # 5. UserInfo y DateFormat
    birthday = (1995 << 16) + (1 << 8) + 1
    user_cmd = Command([
        TLV(0x01, bytes([175])),
        TLV(0x02, (70).to_bytes(2, "big")),
        TLV(0x03, bytes([30])),
        TLV(0x04, birthday.to_bytes(4, "big")),
        TLV(0x05, bytes([1])),
        TLV(0x06, bytes([int(175 * 0.42)])),
        TLV(0x07, bytes([int(175 * 0.83)])),
    ])
    await try_req(session, 0x07, 0x02, user_cmd, "SetUserInfo")
    df_inner = Command([TLV(0x02, b"\x03"), TLV(0x03, b"\x02")])
    await try_req(session, 0x01, 0x04, Command([TLV(0x81, df_inner.to_bytes())]), "SetDateFormat")

    await handle_unsolicited(session)
    await asyncio.sleep(1.5)
    await handle_unsolicited(session)


async def run(address: str, creds_path: Path, force_fresh: bool, do_setup: bool) -> int:
    creds = DeviceCredentials.load_or_create(creds_path, address)
    print(f"[*] Conectando a {address} (fresh={force_fresh or not creds.auth_token_hex})...")
    target = await resolve_ble_target(address)

    async with BleakClient(target, timeout=20.0) as client:
        session = WatchFit3Session(client, creds)
        await session.start()
        await session.authenticate(creds_path, force_fresh=force_fresh)

        if do_setup:
            await send_setup_completion(session)

        print("\n=== ProductInfo (0x01, 0x07) ===")
        prod_req = Command([TLV(i) for i in range(1, 14)])
        prod_resp = await session.request(0x01, 0x07, prod_req, encrypt=True)
        print_tlvs(prod_resp.command)

        print("\n=== BatteryLevel (0x01, 0x08) ===")
        bat_resp = await session.request(0x01, 0x08, Command([TLV(0x01)]), encrypt=True)
        print_tlvs(bat_resp.command)

        print("\n=== TodayTotals (0x07, 0x03) ===")
        tot_resp = await session.request(0x07, 0x03, Command([TLV(0x01)]), encrypt=True)
        print_tlvs(tot_resp.command)

    return 0


def main() -> int:
    import json

    parser = argparse.ArgumentParser(description="Empareja y lee info cifrada del Watch Fit 3")
    parser.add_argument("--address", default="", help="MAC BLE del reloj (opcional si existe device_creds.json)")
    parser.add_argument("--creds", type=Path, default=Path(__file__).parent / "device_creds.json")
    parser.add_argument("--fresh", action="store_true", help="Forzar nuevo PinCode + HiChain auth")
    parser.add_argument("--setup", action="store_true", help="Enviar SetTime, AcceptAgreement y SetUpDeviceStatus")
    args = parser.parse_args()
    addr = args.address
    if not addr and args.creds.exists():
        addr = json.loads(args.creds.read_text(encoding="utf-8")).get("address", "")
    if not addr:
        raise SystemExit("Indicá --address AA:BB:CC:DD:EE:FF para el primer emparejamiento.")
    return asyncio.run(run(addr, args.creds, args.fresh, args.setup))


if __name__ == "__main__":
    raise SystemExit(main())
