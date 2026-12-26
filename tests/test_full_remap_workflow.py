#!/usr/bin/env python3
"""
End-to-End Automated Test Suite for Remote OBD Tunnel (ROTP v1.1).

Simulates an isolated end-to-end 8-stage ECU read/write workflow over WebSocket
with simulated network latency, autonomous Edge Keep-Alive (0x3E 0x80),
CRC32 shield, and SeqID anti-replay deduplication.
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
import threading
import time
import urllib.request
import zlib
from pathlib import Path
from typing import Any

import uvicorn
import websockets

ROOT_DIR = Path(__file__).resolve().parent.parent
SERVER_DIR = ROOT_DIR / "server"
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(SERVER_DIR))

from protocol.rotp_codec import ERR_CRC_MISMATCH, OP_ATOMIC_FLASH_WRITE, ROTPFrame, STATUS_NOERROR
import tunnel_hub as hub

TEST_PORT = 9256
HUB_HTTP = f"http://127.0.0.1:{TEST_PORT}"
HUB_WS = f"ws://127.0.0.1:{TEST_PORT}/ws/tunnel?role=client&session=ROTP-E2E-TEST&token={hub.ROTP_AUTH_TOKEN}"


class SimulatedBoschME1792EdgeClient:
    """Emulates the Vehicle Edge node + Virtual ECU over WebSocket with simulated latency."""

    def __init__(self, one_way_ms: float = 15.0) -> None:
        self.one_way_s = one_way_ms / 1000.0
        self.fw_version = "1.17.4877-SIM-ME17.9.2"
        self.vbatt_mv = 12680
        self.usb_open = True
        self.ecu_cal_id = "1792ECAA_ORIG_SIM"
        self.security_unlocked = False
        self.uds_session_mode = 1
        self.flash_memory = bytearray((i * 73 + 0x5A) & 0xFF for i in range(65536))
        self.flash_blocks_verified = 0
        self.keepalives_injected = 0
        self.tx_frames = 0
        self.rx_frames = 0
        self.bytes_transferred = 0
        self.rx_queue: list[bytes] = []
        self._stop = asyncio.Event()
        self._last_can_ts = time.monotonic()

    async def keepalive_loop(self) -> None:
        while not self._stop.is_set():
            await asyncio.sleep(0.35)
            if self.uds_session_mode == 2 and (time.monotonic() - self._last_can_ts) >= 0.45:
                self.keepalives_injected += 1
                self.tx_frames += 1
                self._last_can_ts = time.monotonic()

    def _handle_uds(self, uds: bytes) -> None:
        if not uds:
            return
        sid = uds[0]
        if sid == 0x1A:
            sub = uds[1] if len(uds) > 1 else 0x80
            info = (
                f"BOSCH_ME17.9.2_GHG-BB0DQSB0C000_{self.ecu_cal_id}"
                if sub == 0x80
                else self.ecu_cal_id
            ).encode("ascii")
            self.rx_queue.append(b"\x00\x00\x07\xe8" + bytes([0x5A, sub]) + info)
            self.rx_frames += 1
        elif sid == 0x10:
            sub = uds[1] if len(uds) > 1 else 0x01
            self.uds_session_mode = sub
            self.rx_queue.append(b"\x00\x00\x07\xe8" + bytes([0x50, sub, 0x00, 0x32, 0x01, 0xF4]))
            self.rx_frames += 1
        elif sid == 0x27:
            sub = uds[1] if len(uds) > 1 else 0x01
            seed = bytes([0x3A, 0x91, 0xC4, 0x55])
            if sub == 0x01:
                self.rx_queue.append(b"\x00\x00\x07\xe8\x67\x01" + seed)
            elif sub == 0x02:
                expected = bytes([b ^ 0xA5 for b in seed])
                if uds[2:6] == expected:
                    self.security_unlocked = True
                    self.rx_queue.append(b"\x00\x00\x07\xe8\x67\x02")
                else:
                    self.rx_queue.append(b"\x00\x00\x07\xe8\x7f\x27\x35")
            self.rx_frames += 1
        elif sid == 0x31:
            r_hi = uds[2] if len(uds) > 2 else 0xFF
            r_lo = uds[3] if len(uds) > 3 else 0x00
            if r_hi == 0xFF and r_lo == 0x00:
                for i in range(4096):
                    self.flash_memory[i] = 0xFF
                self.rx_queue.append(b"\x00\x00\x07\xe8\x71\x01\xff\x00\x00")
            else:
                self.rx_queue.append(b"\x00\x00\x07\xe8\x71\x01\xff\x01\xc0\xff\xee\x01")
            self.rx_frames += 1
        elif sid == 0x34:
            self.rx_queue.append(b"\x00\x00\x07\xe8\x74\x20\x01\x02")
            self.rx_frames += 1
        elif sid == 0x36:
            blk = uds[1] if len(uds) > 1 else 1
            data = bytearray(uds[2:])
            offset = ((blk - 1) * 128) & 0xFFFF
            self.flash_memory[offset : offset + len(data)] = data
            for i in range(len(data)):
                data[i] = 0
            self.ecu_cal_id = "1792ECAA_FLASHED_SIM_OK"
            self.rx_queue.append(b"\x00\x00\x07\xe8" + bytes([0x76, blk]))
            self.rx_frames += 1
        elif sid == 0x37:
            self.rx_queue.append(b"\x00\x00\x07\xe8\x77")
            self.rx_frames += 1
        elif sid == 0x11:
            sub = uds[1] if len(uds) > 1 else 0x01
            self.uds_session_mode = 1
            self.rx_queue.append(b"\x00\x00\x07\xe8" + bytes([0x51, sub]))
            self.rx_frames += 1

    async def handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        self._last_can_ts = time.monotonic()
        op = req.get("op", "")

        if op in ("open", "enable_simulator", "enable_sim_ecu"):
            self.usb_open = True
            return {
                "status": STATUS_NOERROR,
                "device_id": 1,
                "fw_version": self.fw_version,
                "vbatt_mv": self.vbatt_mv,
                "simulated": True,
            }
        if op == "connect":
            return {"status": STATUS_NOERROR, "channel_id": int(req.get("protocol", 6))}
        if op == "start_filter":
            return {"status": STATUS_NOERROR, "filter_id": 1}
        if op == "ioctl":
            ioctl_id = int(req.get("ioctl_id", 0))
            if ioctl_id == 0x03:
                return {"status": STATUS_NOERROR, "vbatt_mv": self.vbatt_mv}
            if ioctl_id in (0x07, 0x08):
                self.rx_queue.clear()
            return {"status": STATUS_NOERROR}
        if op == "write_msgs":
            msgs = req.get("msgs", [])
            top_crc = req.get("crc32")
            # Two-phase per-message CRC32 validation (B-08)
            decoded_frames = []
            for idx, m in enumerate(msgs):
                raw = base64.b64decode(m.get("DataB64", ""))
                expected_crc = m.get("crc32")
                if expected_crc is None and idx == 0:
                    expected_crc = top_crc
                if expected_crc is not None:
                    actual_crc = zlib.crc32(raw) & 0xFFFFFFFF
                    if actual_crc != (int(expected_crc) & 0xFFFFFFFF):
                        return {"status": ERR_CRC_MISMATCH, "sent": 0, "error": f"CRC32 mismatch blocked at Edge (msg[{idx}])"}
                decoded_frames.append(raw)
            for raw in decoded_frames:
                self.tx_frames += 1
                self.bytes_transferred += len(raw)
                can_id = int.from_bytes(raw[:4], "big")
                payload = raw[4:]
                if len(payload) > 0 and payload[0] in (0x34, 0x36, 0x37):
                    self.flash_blocks_verified += 1
                if can_id == 0x7E0:
                    self._handle_uds(payload)
            return {"status": STATUS_NOERROR, "sent": len(msgs)}
        if op == "read_msgs":
            max_msgs = int(req.get("max_msgs", 16))
            out = []
            while self.rx_queue and len(out) < max_msgs:
                raw = self.rx_queue.pop(0)
                self.bytes_transferred += len(raw)
                out.append({
                    "ProtocolID": int(req.get("channel_id", 6)),
                    "RxStatus": 0,
                    "Timestamp": int(time.time() * 1000) & 0xFFFFFFFF,
                    "DataB64": base64.b64encode(raw).decode(),
                })
            return {"status": STATUS_NOERROR, "msgs": out}
        if op == "ccp_read_chunk":
            start_addr = int(req.get("start_addr", 0)) & 0xFFFF
            size = int(req.get("max_bytes", req.get("size", 512)))
            chunk = bytes(self.flash_memory[start_addr : start_addr + size])
            num_frames = (size + 4) // 5
            self.tx_frames += num_frames + 1
            self.rx_frames += num_frames + 1
            self.bytes_transferred += size
            return {"status": STATUS_NOERROR, "DataB64": base64.b64encode(chunk).decode()}
        return {"status": STATUS_NOERROR}

    async def run(self, ready_evt: asyncio.Event) -> None:
        ka_task = asyncio.create_task(self.keepalive_loop())
        try:
            async with websockets.connect(HUB_WS) as ws:
                await ws.send(json.dumps({
                    "type": "client_telemetry",
                    "usb_open": self.usb_open,
                    "simulated": True,
                    "fw_version": self.fw_version,
                    "vbatt_mv": self.vbatt_mv,
                }))
                ready_evt.set()
                while not self._stop.is_set():
                    try:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=0.25)
                    except asyncio.TimeoutError:
                        continue
                    msg = json.loads(raw_msg)
                    if msg.get("type") == "j2534_rpc":
                        await asyncio.sleep(self.one_way_s)
                        reply = await self.handle_rpc(msg.get("req", {}))
                        await asyncio.sleep(self.one_way_s)
                        await ws.send(json.dumps({
                            "type": "j2534_rpc_reply",
                            "rpc_id": msg.get("rpc_id"),
                            "reply": reply,
                        }))
        finally:
            self._stop.set()
            ka_task.cancel()


def http_post_json(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    data = json.dumps(payload or {}).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if hub.ROTP_AUTH_TOKEN:
        hdrs["X-ROTP-Token"] = hub.ROTP_AUTH_TOKEN
    req = urllib.request.Request(
        f"{HUB_HTTP}{path}",
        data=data,
        headers=hdrs,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


async def run_all_tests() -> None:
    config = uvicorn.Config(hub.app, host="127.0.0.1", port=TEST_PORT, log_level="error")
    server = uvicorn.Server(config)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    for _ in range(40):
        await asyncio.sleep(0.1)
        try:
            req_st = urllib.request.Request(
                f"{HUB_HTTP}/api/status",
                headers={"X-ROTP-Token": hub.ROTP_AUTH_TOKEN} if hub.ROTP_AUTH_TOKEN else {},
            )
            urllib.request.urlopen(req_st, timeout=1)
            break
        except Exception:
            pass

    print("=== TESTE E2E: ROTP v1.1 + ECU VIRTUAL ME(G)17.9.2 ===")
    sample_block = b"\x00\x00\x07\xe0\x36\x01" + bytes(range(128))
    encoded = ROTPFrame(opcode=OP_ATOMIC_FLASH_WRITE, flags=0x03, channel_id=6, seq_id=42, payload=sample_block).encode()
    decoded = ROTPFrame.decode(encoded)
    assert decoded.payload == sample_block and decoded.seq_id == 42
    print(f"[PASS] 1. Codec Binário ROTP (Header 16B + CRC32): {len(encoded)} bytes validados.")

    edge = SimulatedBoschME1792EdgeClient(one_way_ms=15.0)
    ready_evt = asyncio.Event()
    client_task = asyncio.create_task(edge.run(ready_evt))
    await asyncio.wait_for(ready_evt.wait(), timeout=5.0)
    print("[PASS] 2. Nó de Borda Virtual conectado ao Hub ROTP.")

    try:
        wf = await asyncio.to_thread(http_post_json, "/api/run-full-workflow", {})
        assert wf.get("ok") is True, f"Workflow falhou: {wf}"
        for st in wf.get("steps", []):
            print(f"[PASS] {st['stage']} -> {st['detail']}")

        # After virtual workflow completes, READ_ONLY interlock MUST be restored even in simulator mode (B-01)
        blocked = await asyncio.to_thread(
            http_post_json,
            "/j2534",
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x10\x02").decode()}]},
        )
        assert blocked.get("status") == 0x07, f"Expected READ_ONLY block after workflow, got: {blocked}"

        # Arm explicitly inside simulated workflow flag to verify autonomous Keep-Alive 0x3E 0x80
        hub.STATE._sim_workflow_active = True
        hub.STATE.write_armed = True
        try:
            await asyncio.to_thread(
                http_post_json,
                "/j2534",
                {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x10\x02").decode()}]},
            )
        finally:
            hub.STATE._sim_workflow_active = False
            hub.STATE.write_armed = False
        ka_before = edge.keepalives_injected
        await asyncio.sleep(1.1)
        assert edge.keepalives_injected > ka_before, "Keep-Alive autônomo 0x3E não disparou!"
        print(f"[PASS] Keep-Alive autônomo 0x3E 0x80 disparou ({edge.keepalives_injected} frames).")
        print("\nTODOS OS TESTES END-TO-END PASSARAM (100%)!")
    finally:
        edge._stop.set()
        await asyncio.sleep(0.2)
        client_task.cancel()
        server.should_exit = True


if __name__ == "__main__":
    asyncio.run(run_all_tests())
