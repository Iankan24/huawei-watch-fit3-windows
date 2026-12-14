"""
Codec e inspector del formato binario `com.huawei.watchface` incluido en paquetes `.hwt`.

Estructura descubierta en ingeniería inversa sobre Huawei Watch Fit 3 (`HWHD13`):
  1. Cabecera (16 bytes LE `<HHIII`): `(version, pb_size, img_table_size, img_blob_size, tail)`
  2. Sección 1 (`pb_size` bytes): layout y enlaces de widgets serializados en Protobuf
  3. Sección 2 (`img_table_size` bytes): pares `<II` `(offset, size)` para sprites `'001'..'NNN'`
  4. Sección 3 (`img_blob_size` bytes): sprites BGRA8888 con cabecera `0x88882345` + `(w, h)` y RLE (`0x23456789` + color + count)
"""

from __future__ import annotations

import argparse
import io
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PIL import Image

IMG_MAGIC = 0x88882345
RLE_MARKER = b"\x89\x67\x45\x23"


@dataclass
class WatchfaceBinary:
    version: int
    protobuf_raw: bytes
    images: list[tuple[int, int, Image.Image]]  # (offset, size, image)


def decode_rle_image(blob: bytes) -> Image.Image:
    """Decodifica un sprite binario Huawei (`0x88882345`) a PIL RGBA."""
    if len(blob) < 8:
        raise ValueError("Sprite demasiado corto")
    magic, w, h = struct.unpack("<IHH", blob[:8])
    if magic != IMG_MAGIC:
        raise ValueError(f"Magic inválido 0x{magic:08x} (esperado 0x{IMG_MAGIC:08x})")

    pos = 8
    out = bytearray()
    while pos + 4 <= len(blob):
        word = blob[pos : pos + 4]
        if word == RLE_MARKER:
            if pos + 12 > len(blob):
                raise ValueError("Run RLE truncado")
            color = blob[pos + 4 : pos + 8]
            cnt = struct.unpack("<I", blob[pos + 8 : pos + 12])[0]
            out.extend(color * cnt)
            pos += 12
        else:
            out.extend(word)
            pos += 4

    if len(out) != w * h * 4 or pos != len(blob):
        raise ValueError(f"Tamaño decodificado inconsistente: {len(out)} != {w * h * 4}")
    return Image.frombuffer("RGBA", (w, h), bytes(out), "raw", "BGRA", 0, 1)


def encode_rle_image(im: Image.Image) -> bytes:
    """Codifica una imagen PIL RGBA al formato sprite RLE `0x88882345` (BGRA8888)."""
    rgba = im.convert("RGBA")
    w, h = rgba.size
    raw = rgba.tobytes("raw", "BGRA")
    out = bytearray(struct.pack("<IHH", IMG_MAGIC, w, h))
    n = w * h
    i = 0
    while i < n:
        px = raw[i * 4 : (i + 1) * 4]
        j = i + 1
        while j < n and raw[j * 4 : (j + 1) * 4] == px:
            j += 1
        cnt = j - i
        if cnt >= 4 or px == RLE_MARKER:
            out.extend(RLE_MARKER)
            out.extend(px)
            out.extend(struct.pack("<I", cnt))
        else:
            for _ in range(cnt):
                out.extend(px)
        i = j
    return bytes(out)


def pb_varint(v: int) -> bytes:
    buf = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            buf.append(byte | 0x80)
        else:
            buf.append(byte)
            break
    return bytes(buf)


def pb_int(fn: int, v: int) -> bytes:
    return pb_varint((fn << 3) | 0) + pb_varint(v)


def pb_bytes(fn: int, data: bytes) -> bytes:
    return pb_varint((fn << 3) | 2) + pb_varint(len(data)) + data


def pb_str(fn: int, text: str) -> bytes:
    return pb_bytes(fn, text.encode("utf-8"))


def pb_msg(fn: int, parts: list[bytes]) -> bytes:
    return pb_bytes(fn, b"".join(parts))


def decode_protobuf(buf: bytes, indent: int = 0) -> list[str]:
    """Decodificador legible genérico para la sección Protobuf de `com.huawei.watchface`."""
    i = 0
    out: list[str] = []
    while i < len(buf):
        tag = 0
        shift = 0
        while True:
            b = buf[i]
            i += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fn = tag >> 3
        wt = tag & 7
        if wt == 0:
            v = 0
            shift = 0
            while True:
                b = buf[i]
                i += 1
                v |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            out.append(("  " * indent) + f"{fn}: {v}")
        elif wt == 2:
            ln = 0
            shift = 0
            while True:
                b = buf[i]
                i += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            sub = buf[i : i + ln]
            i += ln
            is_ascii = bool(sub) and all(32 <= x < 127 for x in sub)
            parsed_sub = None
            if not is_ascii and len(sub) >= 2:
                try:
                    parsed_sub = decode_protobuf(sub, indent + 1)
                except Exception:
                    parsed_sub = None
            if parsed_sub:
                out.append(("  " * indent) + f"{fn} {{")
                out.extend(parsed_sub)
                out.append(("  " * indent) + "}")
            elif is_ascii:
                out.append(("  " * indent) + f"{fn}: {sub.decode()!r}")
            else:
                out.append(("  " * indent) + f"{fn}: <bytes {len(sub)} {sub.hex()}>")
        elif wt == 5:
            v = struct.unpack("<I", buf[i : i + 4])[0]
            i += 4
            out.append(("  " * indent) + f"{fn}: fixed32(0x{v:08x})")
        elif wt == 1:
            v = struct.unpack("<Q", buf[i : i + 8])[0]
            i += 8
            out.append(("  " * indent) + f"{fn}: fixed64(0x{v:016x})")
        else:
            raise ValueError(f"Wire type no soportado: {wt}")
    if i != len(buf):
        raise ValueError("Lectura Protobuf incompleta")
    return out


def parse_watchface_binary(data: bytes) -> WatchfaceBinary:
    ver, s1, s2, s3, _s4 = struct.unpack("<HHIII", data[:16])
    pb_raw = data[16 : 16 + s1]
    sec2 = data[16 + s1 : 16 + s1 + s2]
    sec3 = data[16 + s1 + s2 : 16 + s1 + s2 + s3]
    images: list[tuple[int, int, Image.Image]] = []
    for idx in range(s2 // 8):
        off, sz = struct.unpack("<II", sec2[idx * 8 : (idx + 1) * 8])
        im = decode_rle_image(sec3[off : off + sz])
        images.append((off, sz, im))
    return WatchfaceBinary(version=ver, protobuf_raw=pb_raw, images=images)


def load_watchface_binary_from_hwt(hwt_path: Path) -> WatchfaceBinary:
    with zipfile.ZipFile(hwt_path, "r") as zf:
        names = set(zf.namelist())
        entry = "com.honor.watchface" if "com.honor.watchface" in names else "com.huawei.watchface"
        raw = zf.read(entry)
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as sub_zf:
            if "watchface.bin" in sub_zf.namelist():
                raw = sub_zf.read("watchface.bin")
    except zipfile.BadZipFile:
        pass
    return parse_watchface_binary(raw)


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspector y extractor de `com.huawei.watchface` (.hwt)")
    parser.add_argument("hwt", type=Path, help="Ruta al archivo .hwt")
    parser.add_argument("--extract", type=Path, help="Directorio donde exportar los sprites PNG y el layout protobuf")
    args = parser.parse_args()

    wf = load_watchface_binary_from_hwt(args.hwt)
    print(f"Archivo: {args.hwt} | versión={wf.version} | sprites={len(wf.images)} | protobuf={len(wf.protobuf_raw)}B")
    for idx, (off, sz, im) in enumerate(wf.images[:12]):
        print(f"  id={idx + 1:03d} size={im.size} blob={sz}B off={off}")
    if len(wf.images) > 12:
        print(f"  ... ({len(wf.images) - 12} sprites más)")

    if args.extract:
        args.extract.mkdir(parents=True, exist_ok=True)
        imgs_dir = args.extract / "sprites"
        imgs_dir.mkdir(exist_ok=True)
        for idx, (_off, _sz, im) in enumerate(wf.images):
            im.save(imgs_dir / f"{idx + 1:03d}.png")
        pb_txt = "\n".join(decode_protobuf(wf.protobuf_raw))
        (args.extract / "layout.pb.txt").write_text(pb_txt, encoding="utf-8")
        print(f"Exportado en: {args.extract}")


if __name__ == "__main__":
    main()
