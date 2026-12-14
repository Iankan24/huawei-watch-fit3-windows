"""
BLE Discovery & GATT Inspector for Huawei Watch Fit 3 (Windows / Bleak).

Uso:
  1. Escaneo interactivo (lista dispositivos y permite elegir uno para inspeccionar GATT):
     python ble_scan.py

  2. Solo escanear durante N segundos:
     python ble_scan.py --scan-only --timeout 10

  3. Conectar directo a una dirección MAC conocida e inspeccionar GATT:
     python ble_scan.py --address AA:BB:CC:DD:EE:FF
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData


HUAWEI_KEYWORDS = ("huawei", "watch fit", "honor")
# Company IDs conocidos de Huawei Technologies Co., Ltd. (0x027D = 637)
HUAWEI_COMPANY_IDS = {0x027D}


def is_likely_huawei(device: BLEDevice, adv: AdvertisementData) -> bool:
    name = (device.name or adv.local_name or "").lower()
    if "xiaomi" in name or "mi smart" in name or "amazfit" in name:
        return False
    if any(kw in name for kw in HUAWEI_KEYWORDS):
        return True
    if any(cid in HUAWEI_COMPANY_IDS for cid in adv.manufacturer_data):
        return True
    return False


def format_mfg_data(mfg: dict[int, bytes]) -> str:
    if not mfg:
        return "-"
    parts = [f"0x{cid:04X}:{data.hex()}" for cid, data in mfg.items()]
    return ", ".join(parts)


def decode_printable(data: bytes) -> str | None:
    if not data:
        return None
    try:
        text = data.decode("utf-8")
        if all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in text):
            return text.strip()
    except UnicodeDecodeError:
        pass
    return None


async def scan_devices(timeout: float) -> list[tuple[BLEDevice, AdvertisementData]]:
    print(f"[*] Escaneando dispositivos BLE durante {timeout:.0f}s...")
    discovered = await BleakScanner.discover(timeout=timeout, return_adv=True)

    items = list(discovered.values())
    # Ordenar: probables Huawei primero, luego por RSSI descendente
    items.sort(
        key=lambda pair: (
            0 if is_likely_huawei(pair[0], pair[1]) else 1,
            -(pair[1].rssi if pair[1].rssi is not None else -999),
        )
    )
    return items


def print_scan_results(items: list[tuple[BLEDevice, AdvertisementData]]) -> None:
    if not items:
        print("[!] No se detectaron dispositivos BLE.")
        return

    print("\nDispositivos BLE encontrados:")
    print("-" * 105)
    print(f"{'#':<3} {'Tag':<8} {'Nombre':<28} {'Dirección':<20} {'RSSI':<6} {'Mfg Data / Services'}")
    print("-" * 105)

    for idx, (dev, adv) in enumerate(items, start=1):
        tag = "[HUAWEI]" if is_likely_huawei(dev, adv) else ""
        name = dev.name or adv.local_name or "(sin nombre)"
        if len(name) > 27:
            name = name[:24] + "..."
        rssi = f"{adv.rssi}" if adv.rssi is not None else "?"
        mfg = format_mfg_data(adv.manufacturer_data)
        uuids = ", ".join(adv.service_uuids[:3])
        extra = f"mfg=[{mfg}]"
        if uuids:
            extra += f" uuids=[{uuids}]"
        print(f"{idx:<3} {tag:<8} {name:<28} {dev.address:<20} {rssi:<6} {extra}")
    print("-" * 105)


async def inspect_gatt(address: str, output_path: Path) -> None:
    print(f"\n[*] Intentando conectar por BLE GATT a {address}...")
    report: dict[str, Any] = {
        "address": address,
        "timestamp": datetime.now().isoformat(),
        "services": [],
    }

    async with BleakClient(address, timeout=20.0) as client:
        print(f"[+] Conectado: {client.is_connected} (MTU: {client.mtu_size})")
        report["mtu_size"] = client.mtu_size

        for service in client.services:
            print(f"\n[Service] {service.uuid} ({service.description})")
            svc_entry: dict[str, Any] = {
                "uuid": service.uuid,
                "description": service.description,
                "characteristics": [],
            }

            for char in service.characteristics:
                props = list(char.properties)
                print(f"  ├─ [Char] {char.uuid} | props={props} | {char.description}")
                char_entry: dict[str, Any] = {
                    "uuid": char.uuid,
                    "handle": char.handle,
                    "description": char.description,
                    "properties": props,
                    "descriptors": [],
                }

                if "read" in props:
                    try:
                        raw = bytes(await client.read_gatt_char(char.uuid))
                        char_entry["value_hex"] = raw.hex()
                        text = decode_printable(raw)
                        if text is not None:
                            char_entry["value_utf8"] = text
                            print(f"  │    └─ read: '{text}' (hex: {raw.hex()})")
                        else:
                            print(f"  │    └─ read: hex={raw.hex()} ({len(raw)} bytes)")
                    except Exception as exc:
                        char_entry["read_error"] = str(exc)
                        print(f"  │    └─ read error: {exc}")

                for desc in char.descriptors:
                    print(f"  │    └─ [Desc] {desc.uuid} ({desc.description})")
                    char_entry["descriptors"].append(
                        {"uuid": desc.uuid, "handle": desc.handle, "description": desc.description}
                    )

                svc_entry["characteristics"].append(char_entry)

            report["services"].append(svc_entry)

    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[+] Dump GATT guardado en: {output_path}")


async def async_main() -> int:
    parser = argparse.ArgumentParser(description="BLE Discovery & GATT Inspector para Huawei Watch Fit 3")
    parser.add_argument("--timeout", type=float, default=8.0, help="Duración del escaneo BLE en segundos")
    parser.add_argument("--scan-only", action="store_true", help="Solo escanear sin conectar a ningún dispositivo")
    parser.add_argument("--address", type=str, help="Dirección MAC BLE a inspeccionar directamente")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).parent / "gatt_dump.json",
        help="Ruta donde guardar el JSON con los servicios GATT",
    )
    args = parser.parse_args()

    if args.address:
        await inspect_gatt(args.address, args.output)
        return 0

    items = await scan_devices(args.timeout)
    print_scan_results(items)

    if args.scan_only or not items:
        return 0

    if not sys.stdin.isatty():
        return 0

    choice = input("\nIngresá el número (#) del dispositivo a inspeccionar (o Enter para salir): ").strip()
    if not choice:
        return 0

    try:
        idx = int(choice) - 1
        target_dev, _ = items[idx]
    except (ValueError, IndexError):
        print("[!] Selección inválida.")
        return 1

    await inspect_gatt(target_dev.address, args.output)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(async_main()))
    except KeyboardInterrupt:
        print("\nCancelado por el usuario.")
        raise SystemExit(130)
