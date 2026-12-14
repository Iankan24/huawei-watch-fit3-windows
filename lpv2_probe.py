"""
Probe Huawei LPv2 + HiChain3 para Huawei Watch Fit 3.

Prueba:
  1. LinkParams (0x01, 0x01)
  2. DeviceStatus (0x01, 0x16)
  3. SecurityNegotiation (0x01, 0x33) con authMode=4 (HiChain3)
"""

from __future__ import annotations

import argparse
import asyncio
import secrets

from bleak import BleakClient

from huawei_fit3.auth import resolve_ble_target
from huawei_fit3.protocol import (
    UUID_CHAR_BATTERY,
    UUID_CHAR_READ,
    UUID_CHAR_READ_SEC,
    UUID_CHAR_WRITE,
    Command,
    Lpv2Reassembler,
    Packet,
    TLV,
)


def dump_tlvs(cmd: Command, indent: int = 2) -> None:
    pad = " " * indent
    for tlv in cmd.tlvs:
        extra = f" | int={tlv.as_int()}" if 1 <= len(tlv.value) <= 8 else ""
        try:
            txt = tlv.value.decode("utf-8")
            if txt and all(32 <= ord(c) < 127 for c in txt):
                extra += f" | str={txt!r}"
        except UnicodeDecodeError:
            pass
        print(f"{pad}TLV tag={tlv.tag} (0x{tlv.tag:02X}) len={len(tlv.value)} hex={tlv.value.hex(' ').upper()}{extra}")
        if tlv.tag & 0x80 and tlv.value:
            try:
                dump_tlvs(tlv.as_command(), indent + 4)
            except Exception:
                pass


async def transact(
    client: BleakClient,
    reassembler: Lpv2Reassembler,
    rx_queue: asyncio.Queue[tuple[str, bytes]],
    pkt: Packet,
    label: str,
    timeout: float,
) -> Packet | None:
    for frame in pkt.serialize():
        print(f"\n[->] {label} ({len(frame)} bytes): {frame.hex(' ').upper()}")
        await client.write_gatt_char(UUID_CHAR_WRITE, frame, response=False)

    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            print(f"[!] Timeout esperando respuesta para {label}")
            return None
        try:
            chan, raw = await asyncio.wait_for(rx_queue.get(), timeout=remaining)
        except asyncio.TimeoutError:
            print(f"[!] Timeout esperando respuesta para {label}")
            return None

        print(f"[<-] Recibido en {chan} ({len(raw)} bytes): {raw.hex(' ').upper()}")
        packets = reassembler.feed(raw)
        if packets:
            resp = packets[0]
            print(f"     Packet(service_id=0x{resp.service_id:02X}, command_id=0x{resp.command_id:02X})")
            dump_tlvs(resp.command)
            return resp


async def run_probe(address: str, timeout: float) -> int:
    print(f"[*] Conectando a {address}...")
    rx_queue: asyncio.Queue[tuple[str, bytes]] = asyncio.Queue()
    reassembler = Lpv2Reassembler()
    target = await resolve_ble_target(address)

    async with BleakClient(target, timeout=20.0) as client:
        print(f"[+] Conectado: {client.is_connected} (MTU: {client.mtu_size})")

        try:
            bat = await client.read_gatt_char(UUID_CHAR_BATTERY)
            print(f"[+] Batería (0x2A19): {bat[0]}%")
        except Exception as exc:
            print(f"[!] No se pudo leer batería estándar: {exc}")

        def on_notify(label: str):
            def _cb(_sender, data: bytearray) -> None:
                rx_queue.put_nowait((label, bytes(data)))
            return _cb

        await client.start_notify(UUID_CHAR_READ, on_notify("fe02"))
        try:
            await client.start_notify(UUID_CHAR_READ_SEC, on_notify("fe06"))
        except Exception:
            pass

        lp_pkt = Packet(0x01, 0x01, Command([TLV(1), TLV(2), TLV(3), TLV(4)]))
        resp_lp = await transact(client, reassembler, rx_queue, lp_pkt, "LinkParams (0x01, 0x01)", timeout)
        if not resp_lp:
            return 1

        support_type = resp_lp.command.get(7).as_int() if 7 in resp_lp.command else 0
        enc_method = resp_lp.command.get(12).as_int() if 12 in resp_lp.command else 0
        print(f"[+] deviceSupportType={support_type}, encryptMethod={enc_method}")

        ds_pkt = Packet(0x01, 0x16, Command([TLV(1)]))
        await transact(client, reassembler, rx_queue, ds_pkt, "DeviceStatus (0x01, 0x16)", timeout)

        auth_mode = 4 if support_type == 4 else 2
        android_id = secrets.token_hex(16).upper().encode("utf-8")
        sec_cmd = Command([
            TLV(0x01, bytes([auth_mode])),
            TLV(0x02, b"\x01"),
            TLV(0x05, android_id),
            TLV(0x03, b"\x01"),
            TLV(0x04, b"\x00"),
        ])
        if auth_mode == 4:
            sec_cmd.add(0x06).add(0x07, b"Windows-PC")
        if enc_method == 1:
            sec_cmd.add(0x0D, b"\x01")
        resp_sec = await transact(client, reassembler, rx_queue, Packet(0x01, 0x33, sec_cmd), "SecurityNegotiation (0x01, 0x33)", timeout)
        if not resp_sec:
            return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe LPv2 + HiChain3 para Huawei Watch Fit 3")
    parser.add_argument("--address", required=True, help="MAC BLE del reloj (ej. AA:BB:CC:DD:EE:FF)")
    parser.add_argument("--timeout", type=float, default=6.0, help="Timeout por paso (s)")
    args = parser.parse_args()
    return asyncio.run(run_probe(args.address, args.timeout))


if __name__ == "__main__":
    raise SystemExit(main())
