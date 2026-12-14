"""
Implementación de capa de transporte y criptografía Huawei LPv2 (BLE GATT 0xFE86).
Basado en la especificación abierta de Gadgetbridge (AGPL-3.0) y huawei-lpv2.
"""

from __future__ import annotations

import binascii
import hashlib
import hmac
import math
import secrets
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

UUID_SERVICE_HUAWEI = "0000fe86-0000-1000-8000-00805f9b34fb"
UUID_CHAR_WRITE = "0000fe01-0000-1000-8000-00805f9b34fb"
UUID_CHAR_READ = "0000fe02-0000-1000-8000-00805f9b34fb"
UUID_CHAR_WRITE_SEC = "0000fe05-0000-1000-8000-00805f9b34fb"
UUID_CHAR_READ_SEC = "0000fe06-0000-1000-8000-00805f9b34fb"
UUID_CHAR_BATTERY = "00002a19-0000-1000-8000-00805f9b34fb"
UUID_CHAR_HR = "00002a37-0000-1000-8000-00805f9b34fb"

HUAWEI_MAGIC = 0x5A

TAG_CRYPTO_ENCRYPTION = 124  # 0x7C
TAG_CRYPTO_IV = 125          # 0x7D
TAG_CRYPTO_CIPHERTEXT = 126  # 0x7E
TAG_RESULT = 127             # 0x7F
RESULT_SUCCESS = 100000      # 0x000186A0

DIGEST_SECRETS = {
    1: bytes.fromhex("70FB6C24035FDB552F38898AEEDE3F69"),
    2: bytes.fromhex("93ACDEF76ACB09857DBFE5261AABCD78"),
    3: bytes.fromhex("9C2763A9CCE134766DE3FF6118200553"),
    4: bytes.fromhex("70FB6C24035FDB552F38898AEEDE3F69"),
}


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("VarInt must be non-negative")
    parts = []
    while True:
        byte = value & 0x7F
        value >>= 7
        parts.append(byte | 0x80)
        if value == 0:
            break
    parts[0] &= 0x7F
    return bytes(reversed(parts))


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    value = 0
    pos = offset
    while pos < len(data):
        b = data[pos]
        pos += 1
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            return value, pos - offset
    raise ValueError("Truncated VarInt")


@dataclass
class TLV:
    tag: int
    value: bytes = b""

    def to_bytes(self) -> bytes:
        return bytes([self.tag]) + encode_varint(len(self.value)) + self.value

    def as_int(self, signed: bool = False) -> int:
        return int.from_bytes(self.value, "big", signed=signed)

    def as_str(self) -> str:
        return self.value.decode("utf-8", errors="replace").rstrip("\x00")

    def as_command(self) -> "Command":
        return Command.from_bytes(self.value)


class Command:
    def __init__(self, tlvs: Optional[list[TLV]] = None) -> None:
        self.tlvs: list[TLV] = tlvs if tlvs is not None else []

    def add(self, tag: int, value: bytes = b"") -> "Command":
        self.tlvs.append(TLV(tag & 0xFF, value))
        return self

    def __contains__(self, tag: int) -> bool:
        t = tag & 0xFF
        return any(item.tag == t for item in self.tlvs)

    def get(self, tag: int) -> Optional[TLV]:
        t = tag & 0xFF
        for item in self.tlvs:
            if item.tag == t:
                return item
        return None

    def get_all(self, tag: int) -> list[TLV]:
        t = tag & 0xFF
        return [item for item in self.tlvs if item.tag == t]

    def to_bytes(self) -> bytes:
        return b"".join(tlv.to_bytes() for tlv in self.tlvs)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Command":
        tlvs: list[TLV] = []
        pos = 0
        while pos < len(data):
            tag = data[pos]
            pos += 1
            length, vlen = decode_varint(data, pos)
            pos += vlen
            value = data[pos : pos + length]
            if len(value) < length:
                raise ValueError(f"Truncated TLV value for tag 0x{tag:02X}")
            pos += length
            tlvs.append(TLV(tag, value))
        return cls(tlvs)

    def result_code(self) -> Optional[int]:
        tlv = self.get(TAG_RESULT)
        return tlv.as_int() if tlv else None


def crc16_hqx(data: bytes) -> int:
    return binascii.crc_hqx(data, 0)


def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def aes_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(padded) + enc.finalize()


def aes_gcm_encrypt(data: bytes, key: bytes, iv: bytes, aad: Optional[bytes] = None) -> bytes:
    return AESGCM(key).encrypt(iv, data, aad)


def aes_gcm_decrypt(data: bytes, key: bytes, iv: bytes, aad: Optional[bytes] = None) -> bytes:
    return AESGCM(key).decrypt(iv, data, aad)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    n = math.ceil(length / 32)
    t = b""
    okm = bytearray()
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm.extend(t)
    return bytes(okm[:length])


@dataclass
class Packet:
    service_id: int
    command_id: int
    command: Command

    def serialize(
        self,
        slice_size: int = 514,
        key: Optional[bytes] = None,
        use_gcm: bool = True,
    ) -> list[bytes]:
        raw_tlv = self.command.to_bytes()
        if key is not None:
            iv = secrets.token_bytes(16)
            ct = aes_gcm_encrypt(raw_tlv, key, iv) if use_gcm else aes_cbc_encrypt(raw_tlv, key, iv)
            enc_cmd = Command()
            enc_cmd.add(TAG_CRYPTO_ENCRYPTION, b"\x01")
            enc_cmd.add(TAG_CRYPTO_IV, iv)
            enc_cmd.add(TAG_CRYPTO_CIPHERTEXT, ct)
            raw_tlv = enc_cmd.to_bytes()

        body = bytes([self.service_id & 0xFF, self.command_id & 0xFF]) + raw_tlv
        max_unsliced_body = slice_size - 4 - 2  # header(4) + crc(2)
        if len(body) <= max_unsliced_body:
            head = bytes([HUAWEI_MAGIC]) + (len(body) + 1).to_bytes(2, "big") + b"\x00"
            frame = head + body
            return [frame + crc16_hqx(frame).to_bytes(2, "big")]

        # Sliced transmission (header=5, crc=2)
        max_chunk = slice_size - 5 - 2
        frames: list[bytes] = []
        pos = 0
        flag = 0
        total_len = len(body)
        while pos < total_len:
            chunk = body[pos : pos + max_chunk]
            is_first = pos == 0
            pos += len(chunk)
            is_last = pos >= total_len
            if is_first:
                slice_type = 0x01
            elif is_last:
                slice_type = 0x03
            else:
                slice_type = 0x02

            length_field = len(chunk) + 2  # slice_type + flag included in LPv2 length? Wait:
            # En HuaweiPacket.java: packetSize = 5 + contentSize + 2; lengthField = packetSize - 5 = contentSize + 2!
            head = bytes([HUAWEI_MAGIC]) + length_field.to_bytes(2, "big") + bytes([slice_type, flag & 0xFF])
            frame = head + chunk
            frames.append(frame + crc16_hqx(frame).to_bytes(2, "big"))
            flag += 1
        return frames

    @classmethod
    def decrypt_if_needed(cls, pkt: "Packet", key: Optional[bytes], use_gcm: bool = True) -> "Packet":
        if key is None:
            return pkt
        enc_flag = pkt.command.get(TAG_CRYPTO_ENCRYPTION)
        if enc_flag and enc_flag.value == b"\x01":
            iv_tlv = pkt.command.get(TAG_CRYPTO_IV)
            ct_tlv = pkt.command.get(TAG_CRYPTO_CIPHERTEXT)
            if not iv_tlv or not ct_tlv:
                raise ValueError("Encrypted packet missing IV or ciphertext TLV")
            plain = (
                aes_gcm_decrypt(ct_tlv.value, key, iv_tlv.value)
                if use_gcm
                else aes_cbc_decrypt(ct_tlv.value, key, iv_tlv.value)
            )
            return Packet(pkt.service_id, pkt.command_id, Command.from_bytes(plain))
        return pkt


class Lpv2Reassembler:
    """Reensambla paquetes LPv2 simples y fragmentados desde notificaciones BLE."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._sliced_body = bytearray()

    def feed(self, chunk: bytes) -> list[Packet]:
        self._buf.extend(chunk)
        packets: list[Packet] = []

        while len(self._buf) >= 4:
            if self._buf[0] != HUAWEI_MAGIC:
                raise ValueError(f"Magic byte inválido: 0x{self._buf[0]:02X}")

            expected_size = int.from_bytes(self._buf[1:3], "big")
            total_len = 1 + 2 + expected_size + 2
            if len(self._buf) < total_len:
                break

            frame = bytes(self._buf[:total_len])
            del self._buf[:total_len]

            crc_calc = crc16_hqx(frame[:-2]).to_bytes(2, "big")
            if crc_calc != frame[-2:]:
                raise ValueError(f"CRC mismatch: {crc_calc.hex()} != {frame[-2:].hex()}")

            slice_type = frame[3]
            if slice_type == 0x00:
                body = frame[4:-2]
                packets.append(Packet(body[0], body[1], Command.from_bytes(body[2:])))
            elif slice_type in (0x01, 0x02, 0x03):
                self._sliced_body.extend(frame[5:-2])
                if slice_type == 0x03:
                    body = bytes(self._sliced_body)
                    self._sliced_body.clear()
                    packets.append(Packet(body[0], body[1], Command.from_bytes(body[2:])))
            else:
                raise ValueError(f"Slice type desconocido: 0x{slice_type:02X}")

        return packets


def serialize_raw_payload(
    service_id: int,
    command_id: int,
    raw_payload: bytes,
    slice_size: int = 514,
    key: Optional[bytes] = None,
    use_gcm: bool = True,
) -> list[bytes]:
    """Serializa un payload crudo (sin TLV externo, ej. 0x28/0x06) cifrando si corresponde y fragmentando."""
    payload = raw_payload
    if key is not None:
        iv = secrets.token_bytes(16)
        ct = aes_gcm_encrypt(payload, key, iv) if use_gcm else aes_cbc_encrypt(payload, key, iv)
        enc_cmd = Command()
        enc_cmd.add(TAG_CRYPTO_ENCRYPTION, b"\x01")
        enc_cmd.add(TAG_CRYPTO_IV, iv)
        enc_cmd.add(TAG_CRYPTO_CIPHERTEXT, ct)
        payload = enc_cmd.to_bytes()

    body = bytes([service_id & 0xFF, command_id & 0xFF]) + payload
    max_unsliced_body = slice_size - 4 - 2
    if len(body) <= max_unsliced_body:
        head = bytes([HUAWEI_MAGIC]) + (len(body) + 1).to_bytes(2, "big") + b"\x00"
        frame = head + body
        return [frame + crc16_hqx(frame).to_bytes(2, "big")]

    max_chunk = slice_size - 5 - 2
    frames: list[bytes] = []
    pos = 0
    flag = 0
    total_len = len(body)
    while pos < total_len:
        chunk = body[pos : pos + max_chunk]
        is_first = pos == 0
        pos += len(chunk)
        is_last = pos >= total_len
        slice_type = 0x01 if is_first else (0x03 if is_last else 0x02)
        length_field = len(chunk) + 2
        head = bytes([HUAWEI_MAGIC]) + length_field.to_bytes(2, "big") + bytes([slice_type, flag & 0xFF])
        frame = head + chunk
        frames.append(frame + crc16_hqx(frame).to_bytes(2, "big"))
        flag += 1
    return frames
