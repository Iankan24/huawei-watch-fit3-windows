"""
Autenticación y gestión de sesión HiChain3 para Huawei Watch Fit 3.

Flujo:
  1. LinkParams (0x01, 0x01)
  2. DeviceStatus (0x01, 0x16)
  3. SecurityNegotiation (0x01, 0x33)
  4. PinCode (0x01, 0x2C) -> solo en primer emparejamiento (o si se perdió auth_token)
  5. HiChain (0x01, 0x28):
       - operationCode=1 (auth): 4 pasos -> obtiene auth_token persistente
       - operationCode=2 (bind): pasos 1, 2, 4 -> obtiene session_key AES-256-GCM
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from bleak import BleakClient
from bleak.backends.device import BLEDevice

from .protocol import (
    DIGEST_SECRETS,
    UUID_CHAR_READ,
    UUID_CHAR_WRITE,
    Command,
    Lpv2Reassembler,
    Packet,
    aes_cbc_decrypt,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    hkdf_sha256,
    serialize_raw_payload,
)

async def resolve_ble_target(address: str) -> BLEDevice | str:
    """
    En Windows, si el reloj ya está emparejado en el SO y no emite anuncios BLE,
    pasar un BLEDevice directo evita que Bleak falle buscando advertisements.
    """
    try:
        from winrt.windows.devices.bluetooth import BluetoothCacheMode, BluetoothLEDevice

        addr_int = int(address.replace(":", ""), 16)
        le = await BluetoothLEDevice.from_bluetooth_address_async(addr_int)
        if le is not None:
            try:
                name = le.name
                # Refrescar cache GATT de WinRT para evitar el error intermitente de FE02 faltante
                await le.get_gatt_services_async(BluetoothCacheMode.UNCACHED)
                await asyncio.sleep(0.2)
            finally:
                le.close()
            return BLEDevice(address=address, name=name, details=None)
    except Exception:
        pass
    return address


HICHAIN_GROUP_ID = "7B0BC0CBCE474F6C238D9661C63400B797B166EA7849B3A370FC73A9A236E989"


@dataclass
class DeviceCredentials:
    address: str
    android_id: str
    auth_token_hex: Optional[str] = None

    def save(self, path: Path) -> None:
        data = {
            "address": self.address,
            "android_id": self.android_id,
            "auth_token_hex": self.auth_token_hex,
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load_or_create(cls, path: Path, address: str) -> "DeviceCredentials":
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("address", "").upper() == address.upper():
                return cls(
                    address=address,
                    android_id=data["android_id"],
                    auth_token_hex=data.get("auth_token_hex"),
                )
        return cls(address=address, android_id=secrets.token_hex(16).upper())


class WatchFit3Session:
    """Sesión LPv2 + HiChain3 sobre BleakClient."""

    def __init__(self, client: BleakClient, creds: DeviceCredentials, log_fn: Callable[[str], None] = print) -> None:
        self.client = client
        self.creds = creds
        self.log = log_fn
        self.reassembler = Lpv2Reassembler()
        self.rx_queue: asyncio.Queue[Packet] = asyncio.Queue()
        self.unsolicited_queue: asyncio.Queue[Packet] = asyncio.Queue()

        self.slice_size = 514
        self.auth_version = 1
        self.device_support_type = 4
        self.encrypt_method = 0
        self.session_key: Optional[bytes] = None

    async def start(self) -> None:
        def _on_notify(_sender, data: bytearray) -> None:
            for pkt in self.reassembler.feed(bytes(data)):
                self.rx_queue.put_nowait(pkt)

        await self.client.start_notify(UUID_CHAR_READ, _on_notify)
        if self.client.mtu_size:
            self.slice_size = min(self.slice_size, max(20, self.client.mtu_size - 3))

    async def send_packet(self, service_id: int, command_id: int, command: Command, encrypt: bool = True) -> None:
        key = self.session_key if encrypt else None
        use_gcm = self.encrypt_method == 1 or self.device_support_type == 4
        pkt = Packet(service_id, command_id, command)
        frames = pkt.serialize(slice_size=self.slice_size, key=key, use_gcm=use_gcm)
        for frame in frames:
            await self.client.write_gatt_char(UUID_CHAR_WRITE, frame, response=False)

    async def send_raw(self, service_id: int, command_id: int, raw_payload: bytes, encrypt: bool = True) -> None:
        key = self.session_key if encrypt else None
        use_gcm = self.encrypt_method == 1 or self.device_support_type == 4
        frames = serialize_raw_payload(service_id, command_id, raw_payload, slice_size=self.slice_size, key=key, use_gcm=use_gcm)
        for frame in frames:
            await self.client.write_gatt_char(UUID_CHAR_WRITE, frame, response=False)

    async def next_packet(self, timeout: float = 15.0) -> Packet:
        use_gcm = self.encrypt_method == 1 or self.device_support_type == 4
        if not self.unsolicited_queue.empty():
            return self.unsolicited_queue.get_nowait()
        resp = await asyncio.wait_for(self.rx_queue.get(), timeout=timeout)
        return Packet.decrypt_if_needed(resp, self.session_key, use_gcm=use_gcm)

    async def request(
        self,
        service_id: int,
        command_id: int,
        command: Command,
        encrypt: bool = False,
        timeout: float = 8.0,
    ) -> Packet:
        await self.send_packet(service_id, command_id, command, encrypt=encrypt)
        use_gcm = self.encrypt_method == 1 or self.device_support_type == 4

        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                raise TimeoutError(f"Timeout esperando respuesta (0x{service_id:02X}, 0x{command_id:02X})")
            resp = await asyncio.wait_for(self.rx_queue.get(), timeout=rem)
            resp = Packet.decrypt_if_needed(resp, self.session_key, use_gcm=use_gcm)
            if resp.service_id == service_id and resp.command_id == command_id:
                return resp
            self.unsolicited_queue.put_nowait(resp)

    def _build_hichain_packet(
        self,
        op_code: int,
        request_id: int,
        step: int,
        extra_payload: dict[str, Any],
        is_device_level: Optional[bool] = None,
    ) -> Command:
        android_id_str = self.creds.android_id
        message_id = step | 0x10 if op_code == 2 else step

        payload: dict[str, Any] = {
            "version": {"minVersion": "1.0.0", "currentVersion": "2.0.16"},
            **extra_payload,
        }
        value: dict[str, Any] = {
            "authForm": 0,
            "payload": payload,
            "groupAndModuleVersion": "2.0.1",
            "message": message_id,
        }
        if op_code == 1:
            value.update(
                {
                    "requestId": str(request_id),
                    "groupId": HICHAIN_GROUP_ID,
                    "groupName": "health_group_name",
                    "groupOp": 2,
                    "groupType": 256,
                    "peerDeviceId": android_id_str,
                    "connDeviceId": android_id_str,
                    "appId": "com.huawei.health",
                    "ownerName": "",
                }
            )
        if is_device_level is not None:
            value["isDeviceLevel"] = is_device_level

        cmd = Command()
        cmd.add(0x01, json.dumps(value, separators=(",", ":")).encode("utf-8"))
        cmd.add(0x02, bytes([op_code]))
        cmd.add(0x03, request_id.to_bytes(8, "big"))
        return cmd

    async def _run_hichain(self, op_code: int, base_key: bytes, first_timeout: float = 30.0) -> bytes:
        request_id = int(time.time() * 1000)
        seed = secrets.token_bytes(32)
        rand_self = secrets.token_bytes(16)
        auth_id_self = self.creds.android_id.encode("utf-8")

        # Step 1
        step1_payload: dict[str, Any] = {
            "isoSalt": rand_self.hex().upper(),
            "peerAuthId": auth_id_self.hex().upper(),
            "operationCode": op_code,
            "seed": seed.hex().upper(),
            "peerUserType": 0,
        }
        if op_code == 2:
            step1_payload.update(
                {
                    "pkgName": "com.huawei.devicegroupmanage",
                    "serviceType": HICHAIN_GROUP_ID,
                    "keyLength": 32,
                }
            )
        cmd1 = self._build_hichain_packet(
            op_code, request_id, 1, step1_payload, is_device_level=(False if op_code == 2 else None)
        )
        self.log(f"[HiChain op={op_code}] Enviando Step 1..." + (" (confirmá en el reloj si aparece aviso)" if op_code == 1 else ""))
        resp1 = await self.request(0x01, 0x28, cmd1, encrypt=False, timeout=first_timeout)
        j1_raw = resp1.command.get(0x01).value.decode("utf-8", errors="replace").rstrip("\x00").strip()
        j1 = json.loads(j1_raw)["payload"]
        if j1.get("errorCode", 0) != 0:
            raise RuntimeError(f"HiChain Step 1 errorCode={j1['errorCode']}: {j1}")

        rand_peer = bytes.fromhex(j1["isoSalt"])
        auth_id_peer = bytes.fromhex(j1["peerAuthId"])
        peer_token = bytes.fromhex(j1["token"])

        psk = hmac.new(base_key, seed, hashlib.sha256).digest()
        expected_peer_token = hmac.new(
            psk, rand_peer + rand_self + auth_id_self + auth_id_peer, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(peer_token, expected_peer_token):
            raise RuntimeError("HiChain Step 1 peer_token verification failed")

        # Step 2
        self_token = hmac.new(psk, rand_self + rand_peer + auth_id_peer + auth_id_self, hashlib.sha256).digest()
        cmd2 = self._build_hichain_packet(
            op_code,
            request_id,
            2,
            {"peerAuthId": auth_id_self.hex().upper(), "token": self_token.hex().upper()},
            is_device_level=(False if op_code == 2 else None),
        )
        resp2 = await self.request(0x01, 0x28, cmd2, encrypt=False, timeout=8.0)
        j2_raw = resp2.command.get(0x01).value.decode("utf-8", errors="replace").rstrip("\x00").strip()
        j2 = json.loads(j2_raw)["payload"]
        if j2.get("errorCode", 0) != 0:
            raise RuntimeError(f"HiChain Step 2 errorCode={j2['errorCode']}: {j2}")

        return_code_mac = bytes.fromhex(j2["returnCodeMac"])
        expected_rcm = hmac.new(psk, b"\x00\x00\x00\x00", hashlib.sha256).digest()
        if not hmac.compare_digest(return_code_mac, expected_rcm):
            raise RuntimeError("HiChain Step 2 returnCodeMac verification failed")

        # Step 3: derive iso session key
        salt = rand_self + rand_peer
        iso_session_key = hkdf_sha256(psk, salt, b"hichain_iso_session_key", 32)

        if op_code == 1:
            nonce3 = secrets.token_bytes(12)
            challenge = secrets.token_bytes(16)
            enc_data = aes_gcm_encrypt(challenge, iso_session_key, nonce3, b"hichain_iso_exchange")
            cmd3 = self._build_hichain_packet(
                op_code,
                request_id,
                3,
                {"nonce": nonce3.hex().upper(), "encData": enc_data.hex().upper()},
            )
            resp3 = await self.request(0x01, 0x28, cmd3, encrypt=False, timeout=8.0)
            j3_raw = resp3.command.get(0x01).value.decode("utf-8", errors="replace").rstrip("\x00").strip()
            j3 = json.loads(j3_raw)["payload"]
            if j3.get("errorCode", 0) != 0:
                raise RuntimeError(f"HiChain Step 3 errorCode={j3['errorCode']}: {j3}")
            auth_token = aes_gcm_decrypt(
                bytes.fromhex(j3["encAuthToken"]),
                iso_session_key,
                bytes.fromhex(j3["nonce"]),
                challenge,
            )
            self.creds.auth_token_hex = auth_token.hex()

        # Step 4 (en op=2 messageId usa step=3 -> 0x13, igual que Gadgetbridge GetHiChainRequest)
        msg_step4 = 4 if op_code == 1 else 3
        nonce4 = secrets.token_bytes(12)
        enc_result = aes_gcm_encrypt(b"\x00\x00\x00\x00", iso_session_key, nonce4, b"hichain_iso_result")
        cmd4 = self._build_hichain_packet(
            op_code,
            request_id,
            msg_step4,
            {"nonce": nonce4.hex().upper(), "encResult": enc_result.hex().upper(), "operationCode": op_code},
        )
        resp4 = await self.request(0x01, 0x28, cmd4, encrypt=False, timeout=8.0)
        type_tlv = resp4.command.get(0x04)
        if type_tlv and type_tlv.as_int() == 0:
            j4_raw = resp4.command.get(0x01).value.decode("utf-8", errors="replace").rstrip("\x00").strip()
            j4 = json.loads(j4_raw)["payload"]
            if j4.get("errorCode", 0) != 0:
                raise RuntimeError(f"HiChain Step 4 errorCode={j4['errorCode']}: {j4}")

        if op_code == 2:
            return hkdf_sha256(iso_session_key, salt, b"hichain_return_key", 32)
        return iso_session_key

    async def authenticate(self, creds_path: Path, force_fresh: bool = False) -> None:
        # 1. LinkParams (con 1 reintento breve por latencia de reconexión BLE en Windows)
        lp_req = Command().add(1).add(2).add(3).add(4)
        try:
            lp_resp = await self.request(0x01, 0x01, lp_req, encrypt=False, timeout=5.0)
        except TimeoutError:
            await asyncio.sleep(0.5)
            lp_resp = await self.request(0x01, 0x01, lp_req, encrypt=False, timeout=8.0)

        if 2 in lp_resp.command:
            link_slice = lp_resp.command.get(2).as_int()
            if link_slice > 20:
                self.slice_size = min(self.slice_size, link_slice)
        if 3 in lp_resp.command:
            link_mtu = lp_resp.command.get(3).as_int()
            if link_mtu > 20:
                self.slice_size = min(self.slice_size, link_mtu)
        if 5 in lp_resp.command:
            self.auth_version = int.from_bytes(lp_resp.command.get(5).value[:2], "big")
        if 7 in lp_resp.command:
            self.device_support_type = lp_resp.command.get(7).as_int()
        if 12 in lp_resp.command:
            self.encrypt_method = lp_resp.command.get(12).as_int()

        self.log(
            f"[+] LinkParams: slice={self.slice_size}, auth_ver={self.auth_version}, "
            f"support_type={self.device_support_type}, enc_method={self.encrypt_method}"
        )

        # 2. DeviceStatus
        await self.request(0x01, 0x16, Command().add(0x01), encrypt=False)

        # 3. SecurityNegotiation
        has_token = bool(self.creds.auth_token_hex) and not force_fresh
        sec_req = (
            Command()
            .add(0x01, b"\x04")
            .add(0x02, b"\x02" if has_token else b"\x01")
            .add(0x05, self.creds.android_id.encode("utf-8"))
            .add(0x03, b"\x01")
            .add(0x04, b"\x00")
            .add(0x06)
            .add(0x07, b"Windows-PC")
        )
        if self.encrypt_method == 1:
            sec_req.add(0x0D, b"\x01")
        sec_resp = await self.request(0x01, 0x33, sec_req, encrypt=False)
        self.log(f"[+] SecurityNegotiation OK (peer MAC: {sec_resp.command.get(0x09).as_str() if 9 in sec_resp.command else '?'})")

        # 4. PinCode + HiChain auth si no hay auth_token guardado
        if not has_token:
            pin_resp = await self.request(0x01, 0x2C, Command().add(0x01), encrypt=False, timeout=15.0)
            enc_pin = pin_resp.command.get(0x01).value
            iv_pin = pin_resp.command.get(0x02).value
            digest_key = DIGEST_SECRETS.get(self.auth_version, DIGEST_SECRETS[1])
            pin_code = (
                aes_gcm_decrypt(enc_pin, digest_key, iv_pin)
                if self.encrypt_method == 1
                else aes_cbc_decrypt(enc_pin, digest_key, iv_pin)
            )
            self.log(f"[+] PinCode descifrado ({len(pin_code)} bytes)")
            pin_key = hashlib.sha256(pin_code.hex().upper().encode("utf-8")).digest()
            await self._run_hichain(op_code=1, base_key=pin_key, first_timeout=30.0)
            self.creds.save(creds_path)
            self.log(f"[+] Auth token guardado en {creds_path}")

        # 5. HiChain bind (opCode=2) -> session_key
        assert self.creds.auth_token_hex
        self.session_key = await self._run_hichain(
            op_code=2,
            base_key=bytes.fromhex(self.creds.auth_token_hex),
            first_timeout=10.0,
        )
        self.log(f"[+] Sesión cifrada establecida (AES-256-GCM, key={len(self.session_key)}B)")
