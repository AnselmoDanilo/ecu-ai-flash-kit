#!/usr/bin/env python3
"""
ROTP v1.0 (Remote OBD Tunnel Protocol) Binary & JSON Codec.
Provides CRC32 framing, sequence deduplication (anti-replay for Flash Erase/Write),
and SAE J2534-1 status definitions.
"""
from __future__ import annotations

import base64
import json
import struct
import time
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

ROTP_MAGIC = b"RO"
ROTP_VERSION = 0x01
HEADER_FMT = "<2sBBHHII"  # magic(2s), ver(B), flags(B), opcode(H), channel_id(H), seq_id(I), payload_len(I)
HEADER_SIZE = 16
CRC_SIZE = 4

# Flags
FLAG_ACK_REQ = 0x01
FLAG_IS_REPLY = 0x02
FLAG_ATOMIC_FLASH_BLOCK = 0x04
FLAG_ZEROIZE_RAM = 0x08

# Opcodes
OP_HELLO = 0x0001
OP_PING = 0x0002
OP_TELEMETRY = 0x0003

OP_OPEN = 0x0101
OP_CLOSE = 0x0102
OP_CONNECT = 0x0103
OP_DISCONNECT = 0x0104
OP_START_FILTER = 0x0105
OP_STOP_FILTER = 0x0106
OP_WRITE_MSGS = 0x0107
OP_READ_MSGS = 0x0108
OP_IOCTL = 0x0109
OP_VERSION = 0x010A
OP_LAST_ERROR = 0x010B

OP_CCP_READ_CHUNK = 0x0201
OP_ATOMIC_FLASH_WRITE = 0x0202
OP_KEEPALIVE_CONFIG = 0x0203

OPCODE_BY_NAME = {
    "hello": OP_HELLO,
    "ping": OP_PING,
    "telemetry": OP_TELEMETRY,
    "open": OP_OPEN,
    "close": OP_CLOSE,
    "connect": OP_CONNECT,
    "disconnect": OP_DISCONNECT,
    "start_filter": OP_START_FILTER,
    "stop_filter": OP_STOP_FILTER,
    "write_msgs": OP_WRITE_MSGS,
    "read_msgs": OP_READ_MSGS,
    "ioctl": OP_IOCTL,
    "version": OP_VERSION,
    "last_error": OP_LAST_ERROR,
    "ccp_read_chunk": OP_CCP_READ_CHUNK,
    "atomic_flash_write": OP_ATOMIC_FLASH_WRITE,
    "keepalive_config": OP_KEEPALIVE_CONFIG,
}
NAME_BY_OPCODE = {v: k for k, v in OPCODE_BY_NAME.items()}

# SAE J2534-1 Return Status Codes
STATUS_NOERROR = 0x00
ERR_NOT_SUPPORTED = 0x01
ERR_INVALID_CHANNEL_ID = 0x02
ERR_INVALID_PROTOCOL_ID = 0x03
ERR_NULL_PARAMETER = 0x04
ERR_INVALID_IOCTL_VALUE = 0x05
ERR_INVALID_FLAGS = 0x06
ERR_FAILED = 0x07
ERR_DEVICE_NOT_CONNECTED = 0x08
ERR_TIMEOUT = 0x09
ERR_INVALID_MSG = 0x0A
ERR_BUFFER_EMPTY = 0x10
ERR_CRC_MISMATCH = 0x99


@dataclass
class ROTPFrame:
    opcode: int
    seq_id: int
    channel_id: int = 6
    flags: int = 0
    payload: bytes = b""

    def pack(self) -> bytes:
        hdr = struct.pack(
            HEADER_FMT,
            ROTP_MAGIC,
            ROTP_VERSION,
            self.flags & 0xFF,
            self.opcode & 0xFFFF,
            self.channel_id & 0xFFFF,
            self.seq_id & 0xFFFFFFFF,
            len(self.payload),
        )
        body = hdr + self.payload
        crc = zlib.crc32(body) & 0xFFFFFFFF
        return body + struct.pack("<I", crc)

    @classmethod
    def unpack(cls, raw: bytes) -> "ROTPFrame":
        if len(raw) < HEADER_SIZE + CRC_SIZE:
            raise ValueError(f"ROTP frame too short: {len(raw)} bytes")
        magic, ver, flags, opcode, ch, seq_id, plen = struct.unpack_from(HEADER_FMT, raw, 0)
        if magic != ROTP_MAGIC:
            raise ValueError(f"Invalid ROTP magic: {magic!r}")
        if ver != ROTP_VERSION:
            raise ValueError(f"Unsupported ROTP version: {ver}")
        if len(raw) != HEADER_SIZE + plen + CRC_SIZE:
            raise ValueError(f"Payload length mismatch: expected {plen}, got {len(raw) - HEADER_SIZE - CRC_SIZE}")
        expected_crc = struct.unpack_from("<I", raw, HEADER_SIZE + plen)[0]
        calc_crc = zlib.crc32(raw[: HEADER_SIZE + plen]) & 0xFFFFFFFF
        if expected_crc != calc_crc:
            raise ValueError(f"ROTP CRC32 mismatch: expected 0x{expected_crc:08X}, got 0x{calc_crc:08X}")
        payload = raw[HEADER_SIZE : HEADER_SIZE + plen]
        return cls(opcode=opcode, seq_id=seq_id, channel_id=ch, flags=flags, payload=payload)

    def encode(self) -> bytes:
        return self.pack()

    @classmethod
    def decode(cls, raw: bytes) -> "ROTPFrame":
        return cls.unpack(raw)

    def to_json_envelope(self) -> dict[str, Any]:
        """Converts frame to a WebSocket JSON envelope with CRC32 integrity verification."""
        crc = zlib.crc32(self.payload) & 0xFFFFFFFF
        try:
            body_obj = json.loads(self.payload.decode("utf-8"))
        except Exception:
            body_obj = {"raw_b64": base64.b64encode(self.payload).decode("ascii")}
        return {
            "proto": "ROTP/1.0",
            "op": NAME_BY_OPCODE.get(self.opcode, f"0x{self.opcode:04X}"),
            "opcode": self.opcode,
            "seq": self.seq_id,
            "ch": self.channel_id,
            "flags": self.flags,
            "crc32": crc,
            "ts": round(time.time() * 1000, 2),
            "data": body_obj,
        }


class SequenceDeduplicator:
    """
    Guarantees at-most-once execution for critical ECU state-changing requests
    (e.g., UDS 0x31 Erase, 0x34 RequestDownload, 0x36 TransferData) across WAN retries.
    """

    def __init__(self, max_entries: int = 512):
        self.max_entries = max_entries
        self._cache: OrderedDict[int, dict[str, Any]] = OrderedDict()

    def get_cached_reply(self, seq_id: int) -> dict[str, Any] | None:
        if seq_id in self._cache:
            self._cache.move_to_end(seq_id)
            return self._cache[seq_id]
        return None

    def store_reply(self, seq_id: int, reply: dict[str, Any]) -> None:
        self._cache[seq_id] = reply
        self._cache.move_to_end(seq_id)
        while len(self._cache) > self.max_entries:
            self._cache.popitem(last=False)
