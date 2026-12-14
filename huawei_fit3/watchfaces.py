"""
Gestión e inspección de Watchfaces (.hwt) para Huawei Watch Fit 3 (0x27 / 0x28).
"""

from __future__ import annotations

import base64
import hashlib
import math
import random
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Callable, Optional

from .auth import WatchFit3Session
from .protocol import TLV, Command, RESULT_SUCCESS


async def get_watchface_params(session: WatchFit3Session) -> dict[str, Any]:
    req = Command([TLV(t) for t in (0x01, 0x02, 0x03, 0x04, 0x05, 0x0E, 0x0F)])
    resp = await session.request(0x27, 0x01, req, encrypt=True)
    cmd = resp.command
    return {
        "max_version": cmd.get(0x01).as_str() if 0x01 in cmd else "",
        "width": cmd.get(0x02).as_int() if 0x02 in cmd else 0,
        "height": cmd.get(0x03).as_int() if 0x03 in cmd else 0,
        "support_file_type": cmd.get(0x04).as_int() if 0x04 in cmd else 1,
        "sort": cmd.get(0x05).as_int() if 0x05 in cmd else 0,
        "other_versions": cmd.get(0x06).as_str() if 0x06 in cmd else "",
    }


async def list_watchfaces(session: WatchFit3Session) -> list[dict[str, Any]]:
    resp = await session.request(0x27, 0x02, Command([TLV(0x01), TLV(0x06, b"\x03")]), encrypt=True)
    wfs: list[dict[str, Any]] = []
    c81 = resp.command.get(0x81)
    if not c81:
        return wfs

    for item in c81.as_command().get_all(0x82):
        ic = item.as_command()
        fname = ic.get(0x03).as_str() if 0x03 in ic else ""
        ver = ic.get(0x04).as_str() if 0x04 in ic else ""
        t_flags = ic.get(0x05).as_int() if 0x05 in ic else 0
        exp = ic.get(0x07).as_int() if 0x07 in ic else 0
        wfs.append(
            {
                "file_name": fname,
                "version": ver,
                "display_name": fname,
                "type_flags": t_flags,
                "expanded_type": exp,
                "is_current": int(bool(t_flags & 0x01)),
                "is_factory": int(bool((t_flags >> 1) & 0x01)),
                "is_editable": int(bool((t_flags >> 3) & 0x01)),
                "is_photo": int(bool((t_flags >> 5) & 0x01)),
            }
        )

    # Intentar consultar nombres personalizados (0x27, 0x06)
    if wfs:
        try:
            list_cmd = Command()
            for wf in wfs:
                list_cmd.add(0x83, Command([TLV(0x04, wf["file_name"].encode("utf-8"))]).to_bytes())
            name_req = Command([TLV(0x01, b"\x01"), TLV(0x82, list_cmd.to_bytes())])
            name_resp = await session.request(0x27, 0x06, name_req, encrypt=True, timeout=4.0)
            n82 = name_resp.command.get(0x82)
            if n82:
                names_map: dict[str, str] = {}
                for sub in n82.as_command().get_all(0x83):
                    sc = sub.as_command()
                    if 0x04 in sc and 0x05 in sc:
                        names_map[sc.get(0x04).as_str()] = sc.get(0x05).as_str()
                for wf in wfs:
                    if wf["file_name"] in names_map and names_map[wf["file_name"]]:
                        wf["display_name"] = names_map[wf["file_name"]]
        except Exception:
            pass

    return wfs


async def set_watchface_operation(session: WatchFit3Session, file_name: str, version: str, operation: int) -> int:
    """operation: 1 = activar, 2 = eliminar."""
    req = Command(
        [
            TLV(0x01, file_name.encode("utf-8")),
            TLV(0x02, version.encode("utf-8")),
            TLV(0x03, bytes([operation])),
        ]
    )
    resp = await session.request(0x27, 0x03, req, encrypt=True)
    return resp.command.result_code() or RESULT_SUCCESS


def inspect_hwt(hwt_path: Path) -> dict[str, Any]:
    """Inspecciona un archivo .hwt (ZIP) y extrae metadata XML + imagen preview en base64."""
    info: dict[str, Any] = {
        "filename": hwt_path.name,
        "size_bytes": hwt_path.stat().st_size,
        "title": hwt_path.stem,
        "author": "",
        "screen": "",
        "version": "",
        "entries": [],
        "preview_b64": None,
        "has_watchface_bin": False,
    }
    with zipfile.ZipFile(hwt_path, "r") as zf:
        names = zf.namelist()
        info["entries"] = names
        info["has_watchface_bin"] = "com.huawei.watchface" in names

        xml_name = next((n for n in ("description.xml", "watch_face_info.xml") if n in names), None)
        if xml_name:
            root = ET.fromstring(zf.read(xml_name).decode("utf-8", errors="replace"))
            for tag in ("title", "author", "designer", "screen", "version"):
                el = root.find(tag)
                if el is not None and el.text:
                    info[tag] = el.text.strip()

        for cand in ("preview/cover.jpg", "preview/icon_small.jpg", "preview/cover.png"):
            if cand in names:
                raw_img = zf.read(cand)
                mime = "image/png" if cand.endswith(".png") else "image/jpeg"
                info["preview_b64"] = f"data:{mime};base64,{base64.b64encode(raw_img).decode('ascii')}"
                break
    return info


def extract_watchface_payload(hwt_path: Path) -> tuple[bytes, dict[str, Any]]:
    """
    Replica HuaweiFwHelper.parseAsWatchFace() de Gadgetbridge:
    extrae el binario `com.huawei.watchface` (o `watchface.bin` si viene zipeado)
    desde el archivo .hwt, porque el reloj espera ese payload y no el .hwt ZIP completo.
    """
    import io

    meta = inspect_hwt(hwt_path)
    with zipfile.ZipFile(hwt_path, "r") as zf:
        names = set(zf.namelist())
        entry_name = "com.honor.watchface" if "com.honor.watchface" in names else "com.huawei.watchface"
        if entry_name not in names:
            raise ValueError(f"{hwt_path.name} no contiene '{entry_name}' (entradas: {sorted(names)})")
        inner = zf.read(entry_name)

    # Algunos .hwt empaquetan watchface.bin dentro de com.huawei.watchface como sub-ZIP
    try:
        with zipfile.ZipFile(io.BytesIO(inner), "r") as inner_zf:
            if "watchface.bin" in inner_zf.namelist():
                inner = inner_zf.read("watchface.bin")
    except zipfile.BadZipFile:
        pass

    return inner, meta


async def upload_hwt(
    session: WatchFit3Session,
    hwt_path: Path,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> dict[str, Any]:
    """
    Ejecuta la máquina de estados de subida de Watchface (.hwt) vía servicios 0x28 + 0x27.
    """
    data, meta = extract_watchface_payload(hwt_path)
    sha256 = hashlib.sha256(data).digest()

    wf_id = f"{random.randint(100_000_000, 999_999_999):09d}"
    wf_ver = "1.0.0"
    full_name = f"{wf_id}_{wf_ver}"

    def notify(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(pct, msg)

    notify(0, f"Iniciando envío de {meta.get('title') or hwt_path.name} ({len(data)} bytes payload) como {full_name}...")

    # 1. FileInfoSend (0x28, 0x02)
    info_cmd = Command(
        [
            TLV(0x01, full_name.encode("utf-8")),
            TLV(0x02, len(data).to_bytes(4, "big")),
            TLV(0x03, b"\x01"),  # Filetype.watchface = 1
            TLV(0x05, wf_id.encode("utf-8")),
            TLV(0x06, wf_ver.encode("utf-8")),
        ]
    )
    info_resp = await session.request(0x28, 0x02, info_cmd, encrypt=True, timeout=10.0)
    res_code = info_resp.command.result_code()
    if res_code is not None and res_code != RESULT_SUCCESS:
        raise RuntimeError(f"El reloj rechazó FileInfoSend (0x28/0x02) con código {res_code}")

    file_id = 0
    no_encrypt = 0
    unit_size = 240

    while True:
        pkt = await session.next_packet(timeout=20.0)

        if pkt.service_id == 0x28 and pkt.command_id == 0x03:
            # FileHashSend request del reloj
            file_id = pkt.command.get(0x01).as_int() if 0x01 in pkt.command else 0
            notify(2, f"Enviando SHA-256 (file_id={file_id})...")
            hash_reply = Command([TLV(0x01, bytes([file_id])), TLV(0x03, sha256)])
            await session.send_packet(0x28, 0x03, hash_reply, encrypt=True)

        elif pkt.service_id == 0x28 and pkt.command_id == 0x04:
            # FileUploadConsultAck del reloj
            file_id = pkt.command.get(0x01).as_int() if 0x01 in pkt.command else file_id
            unit_size = pkt.command.get(0x05).as_int() if 0x05 in pkt.command else 240
            no_encrypt = pkt.command.get(0x09).as_int() if 0x09 in pkt.command else 0
            notify(5, f"Parámetros acordados: unit_size={unit_size}, no_encrypt={no_encrypt}")
            ack_cmd = Command([TLV(0x7F, RESULT_SUCCESS.to_bytes(4, "big")), TLV(0x01, bytes([file_id]))])
            if no_encrypt == 1:
                ack_cmd.add(0x09, b"\x01")
            await session.send_packet(0x28, 0x04, ack_cmd, encrypt=True)

        elif pkt.service_id == 0x28 and pkt.command_id == 0x05:
            # FileNextChunkParams del reloj
            bytes_uploaded = pkt.command.get(0x02).as_int() if 0x02 in pkt.command else 0
            next_chunk_size = pkt.command.get(0x03).as_int() if 0x03 in pkt.command else len(data) - bytes_uploaded
            chunk = data[bytes_uploaded : bytes_uploaded + next_chunk_size]
            pct = min(99, max(5, int((bytes_uploaded / max(1, len(data))) * 100)))
            notify(pct, f"Subiendo {bytes_uploaded}/{len(data)} bytes ({pct}%)...")

            num_subs = math.ceil(len(chunk) / max(1, unit_size))
            offset = bytes_uploaded
            for i in range(num_subs):
                sub = chunk[i * unit_size : (i + 1) * unit_size]
                raw = bytes([file_id & 0xFF, i & 0xFF]) + offset.to_bytes(4, "big") + sub
                await session.send_raw(0x28, 0x06, raw, encrypt=(no_encrypt == 0))
                offset += len(sub)

        elif pkt.service_id == 0x28 and pkt.command_id == 0x07:
            # FileUploadResult
            notify(100, "Transferencia completada, confirmando instalación...")
            done_cmd = Command([TLV(0x7F, RESULT_SUCCESS.to_bytes(4, "big")), TLV(0x01, bytes([file_id]))])
            await session.send_packet(0x28, 0x07, done_cmd, encrypt=True)

        elif pkt.service_id == 0x27 and pkt.command_id == 0x05:
            # WatchfaceConfirm
            name = pkt.command.get(0x01).as_str() if 0x01 in pkt.command else wf_id
            ver = pkt.command.get(0x02).as_str() if 0x02 in pkt.command else wf_ver
            report_type = pkt.command.get(0x03).as_int() if 0x03 in pkt.command else 0
            confirm_cmd = Command(
                [
                    TLV(0x01, name.encode("utf-8")),
                    TLV(0x02, ver.encode("utf-8")),
                    TLV(0x7F, RESULT_SUCCESS.to_bytes(4, "big")),
                ]
            )
            await session.send_packet(0x27, 0x05, confirm_cmd, encrypt=True)
            if report_type == 0x02:
                await set_watchface_operation(session, name, ver, 1)
            return {"status": "installed", "watchface_id": name, "version": ver, "report_type": report_type}

        elif pkt.service_id == 0x28 and pkt.command_id == 0x08:
            # FileUploadDeviceResponse (error)
            code = pkt.command.get(0x7F).as_int() if 0x7F in pkt.command else -1
            raise RuntimeError(f"El reloj devolvió FileUploadDeviceResponse (0x28/0x08) con código {code}")
