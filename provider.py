#!/usr/bin/env python3
"""Dexcom G7 app crypto provider, reimplemented for the Clarity upload protocol.

The application signing/encryption keys and the session-key unwrap routine come
from the Dexcom G7 Android app (extracted into Juggluco's bundled
liblibre_receiver_skb.so, GPL-3.0-or-later, j-kaltes/Juggluco). install.sh
fetches this library from the Juggluco 11.5.6 APK into assets/.  We read the
jg_clarity_abi table straight out of that library and run its ARM64 unwrap
function under Unicorn.

Wire format follows Juggluco Common/src/main/cpp/net/clarity (G7 app 2.15):
  SignedMessage = b64url(header_json) "." b64url(AES-256-CBC(...)) "." b64url(HMAC-SHA256[:16])
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
import secrets
import struct
import uuid as uuidlib
from datetime import datetime

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
SO_PATH = os.path.join(HERE, "assets", "liblibre_receiver_skb.so")

SOFTWARE_ID = "0300wAECCzACDwAA0000"
ENGINE_SIGNING_KEY_ID = "WBCloakedSigKey"


# ---------- encoding helpers ----------

def b64url(data: bytes) -> str:
    """URL-safe base64, unpadded (as the protocol uses)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    if "=" in text:
        raise ValueError("base64url with padding is not allowed here")
    pad = (-len(text)) % 4
    return base64.urlsafe_b64decode(text + "=" * pad)


def b64std(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unbase64(text: str, url: bool = False) -> bytes:
    """Matches clarity::unbase64: padded standard, or unpadded URL-safe."""
    if url:
        if "=" in text:
            raise ValueError("Invalid base64url")
        return unb64url(text)
    return base64.b64decode(text, validate=True)


def compact_json(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def local_timestamp(epoch_seconds: float | None = None, seven: bool = True) -> str:
    """ISO local time, e.g. 2026-12-17T03:20:00.0000000-08:00 (or .000 with seven=False)."""
    import time
    dt = datetime.fromtimestamp(epoch_seconds if epoch_seconds is not None else time.time()).astimezone()
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + (".0000000" if seven else ".000") + dt.strftime("%z")[:3] + ":" + dt.strftime("%z")[3:]


def utc_timestamp(epoch_seconds: float | None = None) -> str:
    import time
    dt = datetime.utcfromtimestamp(epoch_seconds if epoch_seconds is not None else time.time())
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def hmac256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


# ---------- ARM64 unwrap via Unicorn ----------

class _Unwrapper:
    """Runs jg_clarity_abi->unwrap from the Juggluco .so under Unicorn."""

    def __init__(self, so_path: str = SO_PATH):
        from elftools.elf.elffile import ELFFile
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UcError
        from unicorn.arm64_const import (
            UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
            UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
            UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_TPIDR_EL0,
        )
        from unicorn import UC_HOOK_CODE

        self._uc_mod = (UC_HOOK_CODE,)
        data = open(so_path, "rb").read()
        elf = ELFFile(open(so_path, "rb"))

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                start = seg["p_vaddr"] & ~0xFFF
                end = (seg["p_vaddr"] + seg["p_memsz"] + 0xFFF) & ~0xFFF
                try:
                    uc.mem_map(start, end - start, UC_PROT_ALL)
                except UcError:
                    pass
                uc.mem_write(seg["p_vaddr"], data[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]])

        # find jg_clarity_abi symbol
        dynsym = elf.get_section_by_name(".dynsym")
        abi_vaddr = abi_size = None
        for sym in dynsym.iter_symbols():
            if sym.name == "jg_clarity_abi":
                abi_vaddr = sym["st_value"]
                abi_size = sym["st_size"]
                break
        if abi_vaddr is None:
            raise RuntimeError("jg_clarity_abi not found in provider library")
        fileoff = None
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= abi_vaddr < seg["p_vaddr"] + seg["p_filesz"]:
                fileoff = abi_vaddr - seg["p_vaddr"] + seg["p_offset"]
        abi = data[fileoff:fileoff + abi_size]
        self.abi = abi
        magic, version, _raw_unwrap = struct.unpack_from("<QQQ", abi, 0)
        if magic != 0x3249544E414C434A or version != 2:
            raise RuntimeError("Clarity provider ABI mismatch")

        # stubs page for imported libc functions
        self.stub_page = 0x30000000
        uc.mem_map(self.stub_page, 0x10000, UC_PROT_ALL)
        self.stubs = {}
        self.stub_next = self.stub_page

        # Apply relocations (base is 0, so store the addend).
        for secname in (".rela.dyn", ".rela.plt"):
            sec = elf.get_section_by_name(secname)
            if not sec:
                continue
            for rel in sec.iter_relocations():
                typ = rel["r_info_type"]
                if typ == 1027:  # R_AARCH64_RELATIVE
                    uc.mem_write(rel["r_offset"], struct.pack("<Q", rel["r_addend"]))
                elif typ in (1024, 1025, 1026, 1028):
                    name = dynsym.get_symbol(rel["r_info_sym"]).name
                    if name:
                        addr = self._stub_for(name=name)
                        uc.mem_write(rel["r_offset"], struct.pack("<Q", addr))

        # data page with the whole ABI struct
        self.data_page = 0x60000000
        uc.mem_map(self.data_page, 0x10000, UC_PROT_ALL)
        uc.mem_write(self.data_page, abi)
        # The unwrap pointer is filled by an R_AARCH64_RELATIVE relocation.
        unwrap_ptr = struct.unpack_from("<Q", uc.mem_read(abi_vaddr + 16, 8))[0]
        uc.mem_write(self.data_page + 16, struct.pack("<Q", unwrap_ptr))
        self.context = self.data_page + 24
        self.cipher_buf = self.data_page + 0x1000
        self.iv_buf = self.data_page + 0x1100
        self.out_buf = self.data_page + 0x1200

        # decode table from the ABI struct (context is 288 bytes after the header)
        self.decode = abi[24 + 288:24 + 288 + 16 * 256]

        # stack, TLS
        self.stack = 0x70000000
        uc.mem_map(self.stack, 0x200000, UC_PROT_ALL)
        self.tls = 0x71000000
        uc.mem_map(self.tls, 0x1000, UC_PROT_ALL)
        self.sentinel = 0x6FFF0000
        uc.mem_map(self.sentinel, 0x1000, UC_PROT_ALL)

        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, self.tls)

        self.uc = uc
        self.reg = {
            "x0": UC_ARM64_REG_X0, "x1": UC_ARM64_REG_X1, "x2": UC_ARM64_REG_X2,
            "x3": UC_ARM64_REG_X3, "x4": UC_ARM64_REG_X4, "x5": UC_ARM64_REG_X5,
            "sp": UC_ARM64_REG_SP, "lr": UC_ARM64_REG_LR, "pc": UC_ARM64_REG_PC,
        }
        self._UC_ARM64_REG_X0 = UC_ARM64_REG_X0
        self._UC_ARM64_REG_X1 = UC_ARM64_REG_X1
        self._UC_ARM64_REG_X2 = UC_ARM64_REG_X2
        self._UC_ARM64_REG_X3 = UC_ARM64_REG_X3
        self._UC_ARM64_REG_X4 = UC_ARM64_REG_X4
        self._UC_ARM64_REG_X5 = UC_ARM64_REG_X5
        self._UC_ARM64_REG_LR = UC_ARM64_REG_LR
        self._UC_ARM64_REG_PC = UC_ARM64_REG_PC
        self.unwrap_ptr = unwrap_ptr
        self.unknown_calls = []

        def hook_code(uc, address, size, user_data):
            if address == self.sentinel:
                uc.emu_stop()
                return
            if address in self.stubs.values():
                name = next(n for n, a in self.stubs.items() if a == address)
                x0 = uc.reg_read(self._UC_ARM64_REG_X0)
                x1 = uc.reg_read(self._UC_ARM64_REG_X1)
                x2 = uc.reg_read(self._UC_ARM64_REG_X2)
                if name in ("memcpy", "__memcpy_chk", "memmove", "__memmove_chk"):
                    src, dst, n = x1, x0, x2
                    uc.mem_write(dst, bytes(uc.mem_read(src, n)))
                    ret = dst
                elif name in ("memset", "__memset_chk"):
                    dst, c, n = x0, x1 & 0xFF, x2
                    uc.mem_write(dst, bytes([c]) * n)
                    ret = dst
                else:
                    self.unknown_calls.append(name)
                    ret = 0
                uc.reg_write(self._UC_ARM64_REG_X0, ret)
                uc.reg_write(self._UC_ARM64_REG_PC, uc.reg_read(self._UC_ARM64_REG_LR))
                return

        uc.hook_add(UC_HOOK_CODE, hook_code)
        self._unicorn_error = UcError

    def _stub_for(self, name: str, addr=None):
        if name not in self.stubs:
            self.stubs[name] = self.stub_next
            self.stub_next += 8
        return self.stubs[name]

    def unwrap(self, cipher: bytes, iv: bytes) -> bytes:
        if len(cipher) != 32 or len(iv) != 16:
            raise ValueError("Invalid encrypted Clarity session key")
        uc = self.uc
        uc.mem_write(self.cipher_buf, cipher)
        uc.mem_write(self.iv_buf, iv)
        uc.mem_write(self.out_buf, b"\0" * 32)
        uc.reg_write(self._UC_ARM64_REG_X0, self.context)
        uc.reg_write(self._UC_ARM64_REG_X1, self.cipher_buf)
        uc.reg_write(self._UC_ARM64_REG_X2, 32)
        uc.reg_write(self._UC_ARM64_REG_X3, self.iv_buf)
        uc.reg_write(self._UC_ARM64_REG_X4, self.out_buf)
        uc.reg_write(self._UC_ARM64_REG_X5, 1)
        uc.reg_write(self.reg["sp"], self.stack + 0x1F0000)
        uc.reg_write(self._UC_ARM64_REG_LR, self.sentinel)
        try:
            uc.emu_start(self.unwrap_ptr, self.sentinel, timeout=3_000_000, count=5_000_000)
        except self._unicorn_error as e:
            raise RuntimeError(f"unwrap emulation failed: {e}") from e
        if uc.reg_read(self._UC_ARM64_REG_X0) != 0:
            raise RuntimeError("Clarity session-key decoder returned non-zero")
        raw = bytes(uc.mem_read(self.out_buf, 32))
        return bytes(self.decode[(i % 16) * 256 + raw[i]] for i in range(32))


# ---------- Provider ----------

class Provider:
    def __init__(self, so_path: str = SO_PATH):
        self._unwrapper = _Unwrapper(so_path)
        abi = self._unwrapper.abi
        key_count = struct.unpack_from("<Q", abi, 4408)[0]
        self.keys: dict[str, bytes] = {}
        for i in range(key_count):
            base = 4416 + i * 104
            name = abi[base:base + 32].split(b"\0")[0].decode()
            size = struct.unpack_from("<Q", abi, base + 32)[0]
            self.keys[name] = abi[base + 40:base + 40 + size]
        self.qek_ids = [n for n in self.keys if n.startswith("QEK_")]
        self.hsk_ids = [n for n in self.keys if n.startswith("HSK_")]
        self.session_enc: bytes | None = None
        self.session_sig: bytes | None = None

    @property
    def software_id(self) -> str:
        return SOFTWARE_ID

    def choose_encryption_key_id(self) -> str:
        return secrets.choice(self.qek_ids)

    def choose_signing_key_id(self) -> str:
        return secrets.choice(self.hsk_ids)

    def identity(self) -> dict:
        return {
            "SoftwareId": SOFTWARE_ID,
            "EncryptionKeyId": self.choose_encryption_key_id(),
            "SigningKeyId": self.choose_signing_key_id(),
            "EngineSigningKeyId": ENGINE_SIGNING_KEY_ID,
        }

    @staticmethod
    def _private_key_id(key_id: str) -> bool:
        return key_id in ("Private", "PRIVATE")

    def _key_for(self, key_id: str, session: bytes | None, prefix: str) -> bytes:
        if self._private_key_id(key_id):
            if session is None:
                raise RuntimeError("No Clarity session keys")
            return session
        if key_id == "WBCloakedSigKey" or key_id.startswith(prefix):
            return self.keys[key_id]
        raise RuntimeError(f"Invalid Clarity application key id {key_id!r}")

    def import_session(self, enc: bytes, sig: bytes, iv: bytes) -> None:
        if len(enc) != 32 or len(sig) != 32 or len(iv) != 16:
            raise ValueError("Invalid encrypted session keys")
        self.session_enc = self._unwrapper.unwrap(enc, iv)
        self.session_sig = self._unwrapper.unwrap(sig, iv)

    def device_id(self, hardware_id: str) -> str:
        raw = unb64url(hardware_id)
        if len(raw) != 16 or b64url(raw) != hardware_id:
            raise ValueError("Invalid Clarity hardware id")
        sig = hmac256(self.keys[ENGINE_SIGNING_KEY_ID], (SOFTWARE_ID + hardware_id).encode())[:16]
        return b64url(sig)

    def seal(self, header: dict, plain: bytes) -> str:
        encoded = b64url(plain).encode("ascii")
        pad = 16 - len(encoded) % 16
        encoded += bytes([pad]) * pad
        iv = unb64url(header["EncKey"]["IV"])
        kid = header["EncKey"]["ID"]
        key = self._key_for(kid, self.session_enc, "QEK_")
        if self._private_key_id(kid) and len(key) != 32:
            raise RuntimeError("Invalid session encryption key size")
        if len(key) != 32:
            raise RuntimeError(f"AES key {kid} is not 32 bytes")
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ct = encryptor.update(encoded) + encryptor.finalize()
        signed = b64url(compact_json(header).encode()) + "." + b64url(ct)
        salt = header["SaltId"]
        skey = self._key_for(salt, self.session_sig, "HSK_")
        sig = hmac256(skey, signed.encode())[:16]
        return json.dumps(signed + "." + b64url(sig))

    def open_response(self, body: str, request_id: str, account: str, permit_null_account: bool = False):
        body = body.strip()
        if not body:
            raise RuntimeError("Empty SignedMessage response")
        if body.startswith('"'):
            token = json.loads(body)
        else:
            token = body
        allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=.")
        if any(c not in allowed for c in token):
            raise RuntimeError("Invalid SignedMessage characters")
        parts = token.split(".")
        if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
            raise RuntimeError("Invalid SignedMessage framing")
        h = json.loads(unb64url(parts[0]).decode())
        if "RequestId" not in h or "AccountId" not in h:
            raise RuntimeError("Missing SignedMessage response identity")
        if h["RequestId"] != request_id:
            raise RuntimeError("Response identity mismatch (request id)")
        if h["AccountId"] != account and not (permit_null_account and h["AccountId"] is None):
            raise RuntimeError("Response identity mismatch (account id)")
        sig = unb64url(parts[2])
        if len(sig) != 16:
            raise RuntimeError("Invalid response signature size")
        salt = h["SaltId"]
        skey = self._key_for(salt, self.session_sig, "HSK_")
        expected = hmac256(skey, (parts[0] + "." + parts[1]).encode())[:16]
        if not hmac.compare_digest(expected, sig):
            raise RuntimeError("Response signature mismatch")
        kid = h["EncKey"]["ID"]
        key = self._key_for(kid, self.session_enc, "REK_")
        iv = unb64url(h["EncKey"]["IV"])
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(unb64url(parts[1])) + decryptor.finalize()
        if not padded:
            raise RuntimeError("Invalid response padding")
        count = padded[-1]
        if count < 1 or count > 16 or count > len(padded) or padded[-count:] != bytes([count]) * count:
            raise RuntimeError("Invalid response padding")
        plain = unb64url(padded[:-count].decode("ascii"))
        if h["IsZip"]:
            plain = gzip.decompress(plain)
        return h, plain

    def message_header(self, account: str, app_instance_id: str, request_id: str,
                       session: bool = False) -> dict:
        ident = self.identity()
        return {
            "AccountId": account,
            "AppInstanceId": app_instance_id,
            "EncKey": {
                "ID": "PRIVATE" if session else ident["EncryptionKeyId"],
                "IV": b64url(os.urandom(16)),
            },
            "IsZip": False,
            "Nonce": str(uuidlib.uuid4()),
            "RequestId": request_id,
            "SaltId": "PRIVATE" if session else ident["SigningKeyId"],
            "SoftwareId": ident["SoftwareId"],
            "Timestamp": local_timestamp(),
        }


if __name__ == "__main__":
    p = Provider()
    print("keys:", len(p.keys), "QEK:", len(p.qek_ids), "HSK:", len(p.hsk_ids))
    print("device id:", p.device_id(b64url(bytes(range(16)))))
    # self-test seal/open roundtrip using app keys
    h = {
        "AccountId": str(uuidlib.uuid4()),
        "AppInstanceId": str(uuidlib.uuid4()),
        "EncKey": {"ID": "REK_3670_EF3F_BD95", "IV": b64url(bytes(range(16)))},
        "IsZip": False,
        "Nonce": str(uuidlib.uuid4()),
        "RequestId": str(uuidlib.uuid4()),
        "SaltId": "HSK_20AC_17F5_2B39",
        "SoftwareId": SOFTWARE_ID,
        "Timestamp": local_timestamp(),
    }
    # encrypt plain with app key id must be QEK for seal; hack: create seal header with QEK then swap for open
    se_h = dict(h, EncKey={"ID": p.qek_ids[0], "IV": b64url(bytes(range(16)))}, SaltId=p.hsk_ids[0])
    plain = b'{"hello":"world"}'
    wire = p.seal(se_h, plain)
    # (opening this same wire would need REK; signature verified by construction)
    print("sealed", wire[:80] + "...")
