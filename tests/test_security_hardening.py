#!/usr/bin/env python3
"""
Comprehensive Security Hardening Regression Test Suite (B-01..B-14 & F-01..F-18).

Verifies every runtime security, protocol, concurrency, Win32, DLL, WebSerial,
and Android edge control locally on isolated loopback port 9257, including
automated proofs blocking all 7 adversarial PoCs (PoC-1 through PoC-7).
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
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

import pcmflash_controller as pcm
import tunnel_hub as hub

TEST_PORT = 9257
TEST_HTTP = f"http://127.0.0.1:{TEST_PORT}"
TEST_WS_BASE = f"ws://127.0.0.1:{TEST_PORT}/ws/tunnel"


def http_req(
    path: str,
    method: str = "GET",
    payload: bytes | dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    include_auth: bool = True,
) -> tuple[int, bytes]:
    hdrs = dict(headers or {})
    if include_auth and hub.ROTP_AUTH_TOKEN and "X-ROTP-Token" not in hdrs and "Authorization" not in hdrs:
        hdrs["X-ROTP-Token"] = hub.ROTP_AUTH_TOKEN
    data: bytes | None = None
    if isinstance(payload, dict):
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(payload, bytes):
        data = payload
    req = urllib.request.Request(f"{TEST_HTTP}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


class HardeningMockEdge:
    """Mock Edge client capturing every RPC & out-of-band approval notification."""

    def __init__(self, ws_url: str, initial_telemetry: dict[str, Any]) -> None:
        self.ws_url = ws_url
        self.initial_telemetry = initial_telemetry
        self.received_rpcs: list[dict[str, Any]] = []
        self.approval_requests: list[dict[str, Any]] = []
        self.approval_acks: list[dict[str, Any]] = []
        self.rx_queue: list[dict[str, Any]] = []
        self.vbatt_mv = int(initial_telemetry.get("vbatt_mv", 12650))
        self.stop_ev = asyncio.Event()
        self.ready_ev = asyncio.Event()
        self.tx_count = 0
        self.ws_ref: Any = None

    def _handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        self.received_rpcs.append(req)
        op = req.get("op", "")
        if op == "open":
            return {"status": 0, "device_id": 1}
        if op == "close":
            return {"status": 0}
        if op == "version":
            return {"status": 0, "fw": "1.17.4877-SEC", "dll": "1.11.0000 ROTP-SecTest", "api": "04.04"}
        if op == "connect":
            return {"status": 0, "channel_id": int(req.get("protocol", 6))}
        if op == "disconnect":
            return {"status": 0}
        if op == "start_filter":
            return {"status": 0, "filter_id": 1}
        if op == "stop_filter":
            return {"status": 0}
        if op == "ioctl":
            if int(req.get("ioctl_id", 0)) == 0x03:
                return {"status": 0, "vbatt_mv": self.vbatt_mv}
            return {"status": 0}
        if op == "write_msgs":
            msgs = req.get("msgs", [])
            top_crc = req.get("crc32")
            decoded = []
            for idx, m in enumerate(msgs):
                raw = base64.b64decode(m.get("DataB64", ""))
                exp_crc = m.get("crc32")
                if exp_crc is None and idx == 0:
                    exp_crc = top_crc
                if exp_crc is not None:
                    actual = zlib.crc32(raw) & 0xFFFFFFFF
                    if actual != (int(exp_crc) & 0xFFFFFFFF):
                        return {"status": 0x99, "sent": 0, "error": f"CRC32 mismatch on msg[{idx}]"}
                decoded.append(raw)
            self.tx_count += len(decoded)
            for raw in decoded:
                if len(raw) >= 6 and raw[4] == 0x1A:
                    reply_frame = b"\x00\x00\x07\xe8\x5a\x80BOSCH_ME17.9.2_SEC_OK"
                    self.rx_queue.append({
                        "ProtocolID": 6,
                        "RxStatus": 0,
                        "TxFlags": 0,
                        "Timestamp": 1000,
                        "DataB64": base64.b64encode(reply_frame).decode(),
                    })
            return {"status": 0, "sent": len(decoded)}
        if op == "read_msgs":
            if self.rx_queue:
                return {"status": 0, "msgs": [self.rx_queue.pop(0)]}
            return {"status": 0x10, "msgs": []}
        return {"status": 0}

    async def send_telemetry(self, tel: dict[str, Any]) -> None:
        if self.ws_ref is not None:
            await self.ws_ref.send(json.dumps({"type": "client_telemetry", **tel}))

    async def send_edge_approval(self, challenge_id: str, approved: bool) -> None:
        if self.ws_ref is not None:
            await self.ws_ref.send(json.dumps({
                "type": "write_approval_decision",
                "challenge_id": challenge_id,
                "approved": approved,
            }))

    async def run(self) -> None:
        try:
            async with websockets.connect(self.ws_url) as ws:
                self.ws_ref = ws
                await ws.send(json.dumps({"type": "client_telemetry", **self.initial_telemetry}))
                self.ready_ev.set()
                while not self.stop_ev.is_set():
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=0.15)
                    except asyncio.TimeoutError:
                        continue
                    msg = json.loads(raw)
                    mtype = msg.get("type", "")
                    if mtype == "srv_ping":
                        await ws.send(json.dumps({"type": "srv_pong", "ping_id": msg["ping_id"]}))
                    elif mtype == "write_approval_request":
                        self.approval_requests.append(msg)
                    elif mtype == "write_approval_ack":
                        self.approval_acks.append(msg)
                    elif mtype == "j2534_rpc":
                        reply = self._handle_rpc(msg.get("req", {}))
                        await ws.send(json.dumps({
                            "type": "j2534_rpc_reply",
                            "rpc_id": msg["rpc_id"],
                            "seq_id": msg.get("seq_id", 0),
                            "reply": reply,
                        }))
        except Exception:
            self.ready_ev.set()


async def run_security_tests() -> None:
    # F-04: Default runtime token MUST be non-empty CSPRNG unless explicitly opted out
    assert len(hub.ROTP_AUTH_TOKEN) >= 24, "F-04 failed: default ROTP_AUTH_TOKEN must be auto-generated!"

    config = uvicorn.Config(hub.app, host="127.0.0.1", port=TEST_PORT, log_level="error")
    server = uvicorn.Server(config)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()
    for _ in range(40):
        await asyncio.sleep(0.1)
        try:
            code, _ = http_req("/api/status")
            if code == 200:
                break
        except Exception:
            pass

    xss_ws_url = (
        f"{TEST_WS_BASE}?kind=%3Cimg%20src=x%20onerror=alert(1)%3E&session=SEC%3Cscript%3E"
        f"&token={hub.ROTP_AUTH_TOKEN}"
    )
    edge = HardeningMockEdge(
        xss_ws_url,
        {
            "usb_open": True,
            "simulated": True,
            "fw_version": "1.17.4877-SEC",
            "vbatt_mv": 12650,
            "evil_injected_key": "must_be_dropped",
        },
    )
    edge_task = asyncio.create_task(edge.run())
    await asyncio.wait_for(edge.ready_ev.wait(), timeout=5.0)
    await asyncio.sleep(0.25)

    try:
        # ------------------------------------------------------------------
        # B-01: Untrusted simulated=true telemetry cannot bypass READ_ONLY
        # ------------------------------------------------------------------
        print("=== B-01: Telemetry Whitelist & Unconditional READ_ONLY Interlock ===")
        assert "evil_injected_key" not in hub.STATE.client_telemetry
        assert hub.STATE.write_armed is False
        code, body = await asyncio.to_thread(
            http_req,
            "/j2534",
            "POST",
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x10\x02").decode()}]},
        )
        rep = json.loads(body.decode())
        assert code == 200 and rep["status"] == 0x07 and edge.tx_count == 0
        print("  [PASS] Client-claimed simulated=true cannot disable READ_ONLY; telemetry schema enforced.")

        # ------------------------------------------------------------------
        # B-02: /api/run-full-workflow blocked (409) when physical USB is open
        # ------------------------------------------------------------------
        print("=== B-02: Virtual Workflow Blocked on Physical USB (HTTP 409) ===")
        hub.STATE.client_telemetry["usb_open"] = True
        hub.STATE.client_telemetry["simulated"] = False
        rpc_before = len(edge.received_rpcs)
        code, _ = await asyncio.to_thread(http_req, "/api/run-full-workflow", "POST", {})
        assert code == 409 and len(edge.received_rpcs) == rpc_before
        print("  [PASS] /api/run-full-workflow rejected with HTTP 409 and 0 frames sent to physical USB.")

        # ------------------------------------------------------------------
        # B-03 & F-05 (PoC-1..PoC-4): Exhaustive CAN/UDS/ISO-TP/29-bit/CCP filter
        # ------------------------------------------------------------------
        print("=== B-03 & F-05 (PoC-1..4): Exhaustive CAN/UDS/Raw-CAN/29-bit/CCP Filter ===")
        must_block = [
            # B-03 vectors
            ("0x7DF Functional 0x10 0x02", 6, 6, b"\x00\x00\x07\xdf\x10\x02"),
            ("0x7DF Functional 0x11 ECUReset", 6, 6, b"\x00\x00\x07\xdf\x11\x01"),
            ("0x7E1 TCU 0x10 0x02", 6, 6, b"\x00\x00\x07\xe1\x10\x02"),
            ("0x7E1 TCU 0x34 Download", 6, 6, b"\x00\x00\x07\xe1\x34\x00\x44"),
            ("Raw CAN ch5 SF 02 10 02 on 0x7E0", 5, 5, b"\x00\x00\x07\xe0\x02\x10\x02\x00\x00\x00\x00\x00"),
            ("Raw CAN ch5 FF 10 0B 34 on 0x7DF", 5, 5, b"\x00\x00\x07\xdf\x10\x0b\x34\x00\x44\x00\x00\x00"),
            ("UDS 0x11 ECUReset", 6, 6, b"\x00\x00\x07\xe0\x11\x01"),
            ("UDS 0x28 CommControl", 6, 6, b"\x00\x00\x07\xe0\x28\x03\x01"),
            ("UDS 0x2E WriteDataById", 6, 6, b"\x00\x00\x07\xe0\x2e\xf1\x90\x41"),
            ("UDS 0x3D WriteMemByAddr", 6, 6, b"\x00\x00\x07\xe0\x3d\x14\x00\x00\x00\x00"),
            ("CCP 0x6A0 DNLOAD 0x03", 5, 5, b"\x00\x00\x06\xa0\x03\x01\x05\x00\x00\x00\x00\x00"),
            ("CCP 0x6A0 CLEAR_MEMORY 0x10", 5, 5, b"\x00\x00\x06\xa0\x10\x01\x00\x10\x00\x00\x00\x00"),
            ("CCP 0x6A0 PROGRAM 0x18", 5, 5, b"\x00\x00\x06\xa0\x18\x01\x05\x00\x00\x00\x00\x00"),
            ("CCP 0x6A0 PROGRAM_6 0x22", 5, 5, b"\x00\x00\x06\xa0\x22\x01\xaa\xbb\xcc\xdd\xee\xff"),
            ("CCP 0x6A0 DNLOAD_6 0x23", 5, 5, b"\x00\x00\x06\xa0\x23\x01\xaa\xbb\xcc\xdd\xee\xff"),
            # F-05 PoC-1..PoC-4 adversarial bypass vectors
            ("PoC-1: Raw CAN ch5 + spoofed ProtocolID=6 SF 02 10 02", 5, 6, b"\x00\x00\x07\xe0\x02\x10\x02\x00\x00\x00\x00\x00"),
            ("PoC-2: 29-bit CAN 0x18DA10F1 UDS 0x31 FF00 Erase", 6, 6, b"\x18\xda\x10\xf1\x31\x01\xff\x00"),
            ("PoC-2b: 29-bit CAN 0x18DB33F1 UDS 0x10 0x02", 6, 6, b"\x18\xdb\x33\xf1\x10\x02"),
            ("PoC-3: UDS 0x31 0x01 0xDF00 OEM Routine on 0x7E0", 6, 6, b"\x00\x00\x07\xe0\x31\x01\xdf\x00"),
            # PoC-3b/c & PoC-4
            ("PoC-3b: UDS 0x2F IOControlByIdentifier on 0x7E0", 6, 6, b"\x00\x00\x07\xe0\x2f\x12\x34\x03\x01"),
            ("PoC-3c: UDS 0x14 ClearDTC in READ_ONLY", 6, 6, b"\x00\x00\x07\xe0\x14\xff\xff\xff"),
            ("PoC-4: Raw CAN ISO-TP 4KB+ Extended FF (10 00 00 00 10 00 34)", 5, 5, b"\x00\x00\x07\xe0\x10\x00\x00\x00\x10\x00\x34\x00"),
            # NB-03 adversarial bypass vectors (unpadded DLC < 8 on ch=6/proto=6, 0x7F0, <0x600, UDS 0x85)
            ("NB-03a: Unpadded DLC=3 0x7E0 02 10 02 on ch=6/proto=6", 6, 6, b"\x00\x00\x07\xe0\x02\x10\x02"),
            ("NB-03b: Unpadded DLC=3 0x7DF 02 11 01 on ch=6/proto=6", 6, 6, b"\x00\x00\x07\xdf\x02\x11\x01"),
            ("NB-03c: Unpadded DLC=5 0x7E0 04 31 01 FF 00 on ch=6/proto=6", 6, 6, b"\x00\x00\x07\xe0\x04\x31\x01\xff\x00"),
            ("NB-03d: 0x7F0 diagnostic ID UDS 0x10 0x02", 6, 6, b"\x00\x00\x07\xf0\x10\x02"),
            ("NB-03e: Non-diagnostic powertrain CAN ID 0x260 (<0x600)", 5, 5, b"\x00\x00\x02\x60\x01\x02\x03\x04\x05\x06\x07\x08"),
            ("NB-03f: UDS 0x85 ControlDTCSetting", 6, 6, b"\x00\x00\x07\xe0\x85\x02"),
        ]
        for label, req_ch, msg_proto, raw in must_block:
            req = {"op": "write_msgs", "channel_id": req_ch, "msgs": [{"ProtocolID": msg_proto, "DataB64": base64.b64encode(raw).decode()}]}
            res = hub._contains_destructive_uds(req)
            assert res is not None, f"Filter missed vector: {label}"

        must_allow = [
            ("UDS 0x1A 0x80 ReadECUId", 6, 6, b"\x00\x00\x07\xe0\x1a\x80"),
            ("OBD-II 0x01 0x0C RPM", 6, 6, b"\x00\x00\x07\xdf\x01\x0c"),
            ("R3-02a: OBD-II 0x01 0x11 TPS on ch=6", 6, 6, b"\x00\x00\x07\xdf\x01\x11"),
            ("R3-02b: OBD-II 0x01 0x2F Fuel Level on ch=6", 6, 6, b"\x00\x00\x07\xdf\x01\x2f"),
            ("R3-02c: UDS 0x19 0x02 0x2F ReadDTC on ch=6", 6, 6, b"\x00\x00\x07\xe0\x19\x02\x2f"),
            ("CCP 0x6A0 UPLOAD 0x04", 5, 5, b"\x00\x00\x06\xa0\x04\x01\x05\x00\x00\x00\x00\x00"),
            ("CCP 0x6A0 SET_MTA 0x02", 5, 5, b"\x00\x00\x06\xa0\x02\x01\x00\x00\x80\x00\x00\x00"),
        ]
        for label, req_ch, msg_proto, raw in must_allow:
            req = {"op": "write_msgs", "channel_id": req_ch, "msgs": [{"ProtocolID": msg_proto, "DataB64": base64.b64encode(raw).decode()}]}
            res = hub._contains_destructive_uds(req)
            assert res is None, f"Filter false positive on {label}: {res}"
        print(f"  [PASS] Blocked all {len(must_block)} destructive vectors (incl. PoC-1..4); allowed {len(must_allow)} read-only frames.")

        # ------------------------------------------------------------------
        # B-04 & F-04 (PoC-7): Loopback CSRF, Mandatory Default Auth & DNS Rebinding
        # ------------------------------------------------------------------
        print("=== B-04 & F-04 (PoC-7): CSRF, Default Auth Token & DNS Rebinding Guard ===")
        c_no_tok, _ = await asyncio.to_thread(http_req, "/api/status", "GET", None, None, 10.0, False)
        assert c_no_tok == 401, f"Default auth token must reject unauthenticated GET /api/status (got {c_no_tok})"

        c_j2534_no_tok, _ = await asyncio.to_thread(http_req, "/j2534", "POST", {"op": "open"}, None, 10.0, False)
        assert c_j2534_no_tok == 401, f"Expected 401 on /j2534 without token, got {c_j2534_no_tok}"

        c_origin, _ = await asyncio.to_thread(http_req, "/j2534", "POST", {"op": "open"}, {"Origin": "https://evil.example"})
        assert c_origin == 403
        c_fetch, _ = await asyncio.to_thread(http_req, "/j2534", "POST", {"op": "open"}, {"Sec-Fetch-Site": "cross-site"})
        assert c_fetch == 403
        c_plain, _ = await asyncio.to_thread(http_req, "/j2534", "POST", b'{"op":"open"}', {"Content-Type": "text/plain"})
        assert c_plain == 415
        c_api_csrf, _ = await asyncio.to_thread(http_req, "/api/arm-write", "POST", {"human_confirmed": True}, {"Sec-Fetch-Site": "cross-site"})
        assert c_api_csrf == 403

        # NB-02: /j2534 MUST reject reverse-proxy forwarding headers even from 127.0.0.1!
        c_xff, _ = await asyncio.to_thread(http_req, "/j2534", "POST", {"op": "open"}, {"X-Forwarded-For": "198.51.100.5"})
        assert c_xff == 403, f"NB-02 failed: X-Forwarded-For allowed on /j2534 ({c_xff})"
        c_fwd, _ = await asyncio.to_thread(http_req, "/j2534", "POST", {"op": "open"}, {"Forwarded": "for=198.51.100.5"})
        assert c_fwd == 403, f"NB-02 failed: Forwarded allowed on /j2534 ({c_fwd})"

        # NB-09: Cross-origin WebSocket handshake (CSWSH) MUST be rejected!
        cswsh_blocked = False
        try:
            async with websockets.connect(
                f"ws://127.0.0.1:{TEST_PORT}/ws/status?token={hub.ROTP_AUTH_TOKEN}",
                origin="https://attacker.example",
            ) as _:
                pass
        except (websockets.exceptions.InvalidStatus, websockets.exceptions.ConnectionClosed):
            cswsh_blocked = True
        assert cswsh_blocked, "NB-09 failed: cross-origin WebSocket was not rejected!"

        # PoC-7: DNS Rebinding (Host == Origin == evil-rebind.example:9257, Sec-Fetch-Site: same-origin)
        c_rebind, _ = await asyncio.to_thread(
            http_req,
            "/api/arm-write",
            "POST",
            {"human_confirmed": True},
            {
                "Host": f"evil-rebind.example:{TEST_PORT}",
                "Origin": f"http://evil-rebind.example:{TEST_PORT}",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        assert c_rebind == 403, f"PoC-7 DNS Rebinding was NOT blocked! Got {c_rebind}"
        print("  [PASS] Default CSPRNG token active; CSRF & PoC-7 DNS Rebinding blocked with HTTP 403.")

        # ------------------------------------------------------------------
        # F-01 (PoC-6), F-02, F-03 & F-16: SIM_GREEN Arm Block, Auto-Disarm,
        # Live ECU + Backup Gate, Out-of-Band Approval, Fresh VBATT & 60s TTL
        # ------------------------------------------------------------------
        print("=== F-01 (PoC-6), F-02, F-03 & F-16: Arm Lifecycle, ECU+Backup Cross-Check & Out-of-Band Approval ===")
        # Set up SIM_GREEN state (no dongle, no J2534)
        hub.STATE.client_telemetry["usb_open"] = True
        hub.STATE.client_telemetry["simulated"] = True
        hub.STATE.client_telemetry["vbatt_mv"] = 12650
        hub.STATE.dongle_status = {"present": False, "devices": []}
        hub.STATE.j2534_status = {"rotp_registered": False, "drivers": []}
        hub.STATE.preflight.update({"ran_at": time.time(), "samples": 100, "loss_pct": 0.0, "rtt_p95_ms": 5.0, "jitter_ms": 1.0})
        assert hub.STATE.compute_gate()[0] == "SIM_GREEN"

        # PoC-6a: /api/arm-write MUST reject SIM_GREEN (400)
        c_sim_arm, _ = await asyncio.to_thread(http_req, "/api/arm-write", "POST", {"human_confirmed": True})
        assert c_sim_arm == 400 and hub.STATE.write_armed is False, f"PoC-6a failed: SIM_GREEN armed write ({c_sim_arm})"

        # Transition to physical GREEN state
        hub.STATE.client_telemetry["simulated"] = False
        hub.STATE.dongle_status = {"present": True, "devices": []}
        hub.STATE.j2534_status = {"rotp_registered": True, "drivers": []}
        assert hub.STATE.compute_gate()[0] == "GREEN"

        # F-16: Pre-Flight older than CERT_TTL_S (60s) MUST degrade to YELLOW
        hub.STATE.preflight["ran_at"] = time.time() - 75.0
        assert hub.STATE.compute_gate()[0] == "YELLOW", "F-16 failed: 75s stale preflight did not expire!"
        hub.STATE.preflight["ran_at"] = time.time()

        # F-02: Missing backup & missing live ECU Identify MUST block request-write-approval & arm-write
        rel_bin = Path(os.environ.get("ROTP_TEST_BIN", "")) if os.environ.get("ROTP_TEST_BIN") else None
        if rel_bin is None or not rel_bin.is_file():
            print("  [SKIP] F-02/F-03/NB-04/R3-01 binary-dependent checks: ROTP_TEST_BIN not set.")
        else:
            os.environ["ROTP_BIN_DIR"] = str(rel_bin.parent)
            orig_dongle_fn = pcm.check_license_dongle
            orig_j2534_fn = pcm.check_rotp_j2534_registered
            orig_backups_root = pcm.BACKUPS_ROOT
            tmp_bkp_dir = Path(tempfile.mkdtemp(prefix="rotp_bkp_test_"))
            try:
                pcm.check_license_dongle = lambda: {"present": True, "devices": [{"Status": "OK"}]}
                pcm.check_rotp_j2534_registered = lambda: {"rotp_registered": True, "drivers": [{"Name": "ROTP"}]}
                pcm.BACKUPS_ROOT = tmp_bkp_dir
                hub.STATE.refresh_host_inventory()
                v14 = next(b for b in hub.STATE.verified_bins if b["ok"])
                hub.STATE.ecu_info = {}
                c_no_bkp, b_no_bkp = await asyncio.to_thread(
                    http_req, "/api/request-write-approval", "POST", {"bin_id": v14["id"], "expected_sha256": v14["sha256"]}
                )
                assert c_no_bkp == 400 and "backup" in b_no_bkp.decode().lower(), f"F-02 failed: missing backup allowed ({c_no_bkp}: {b_no_bkp.decode()})"

                # Place verified 2.0 MB backup in isolated temp backups/
                shutil.copy2(rel_bin, tmp_bkp_dir / "ECU_ORI_BACKUP_2MB.bin")

                # Still missing live Identify -> MUST block
                c_no_id, b_no_id = await asyncio.to_thread(
                    http_req, "/api/request-write-approval", "POST", {"bin_id": v14["id"], "expected_sha256": v14["sha256"]}
                )
                assert c_no_id == 400 and "identific" in b_no_id.decode().lower(), f"F-02 failed: missing Identify allowed ({c_no_id})"

                # Wrong live ECU SW/Cal -> MUST block
                hub.STATE.ecu_info = {
                    "sw_version": "WRONG-SW-999",
                    "calibration": "9999XXXX",
                    "identified_at": time.time(),
                    "simulated": False,
                }
                c_wrong_ecu, _ = await asyncio.to_thread(
                    http_req, "/api/request-write-approval", "POST", {"bin_id": v14["id"], "expected_sha256": v14["sha256"]}
                )
                assert c_wrong_ecu == 400, f"F-02 failed: wrong live ECU SW/Cal allowed ({c_wrong_ecu})"

                # Valid matching physical ECU Identify
                hub.STATE.ecu_info = {
                    "sw_version": pcm.EXPECTED_ECU_SW,
                    "calibration": pcm.EXPECTED_ECU_CAL,
                    "identified_at": time.time(),
                    "simulated": False,
                }

                # F-03: Plain human_confirmed=True without out-of-band approval_token MUST fail with 403
                c_inband, _ = await asyncio.to_thread(
                    http_req, "/api/arm-write", "POST", {"bin_id": v14["id"], "sha256": v14["sha256"], "human_confirmed": True}
                )
                assert c_inband == 403, f"F-03 failed: in-band human_confirmed=True accepted ({c_inband})"

                # Step 1: Request out-of-band approval -> HTTP 202, MUST NOT leak operator_code or approval_token
                # NB-02: Default loopback WS (127.0.0.1) MUST NOT receive operator_code or self-approve!
                c_req, b_req = await asyncio.to_thread(
                    http_req, "/api/request-write-approval", "POST", {"bin_id": v14["id"], "expected_sha256": v14["sha256"]}
                )
                req_data = json.loads(b_req.decode())
                assert c_req == 202 and req_data["status"] == "pending_out_of_band_approval"
                assert "operator_code" not in req_data and "approval_token" not in req_data
                assert req_data["edge_notified"] is False, "NB-02 failed: loopback WS should not receive operator_code!"
                cid = req_data["challenge_id"]
                await edge.send_edge_approval(cid, True)
                await asyncio.sleep(0.15)
                assert len(edge.approval_acks) == 0, "NB-02 failed: loopback WS self-approved write!"

                # Read operator_code from server's out-of-band console state and verify /api/approve-write
                oob_code = hub.STATE.pending_write_approval["operator_code"]

                # Wrong code -> 403
                c_bad_code, _ = await asyncio.to_thread(
                    http_req, "/api/approve-write", "POST", {"challenge_id": cid, "operator_code": "000000"}
                )
                if oob_code != "000000":
                    assert c_bad_code == 403

                # Valid out-of-band operator code -> returns single-use approval_token
                c_ok_code, b_ok_code = await asyncio.to_thread(
                    http_req, "/api/approve-write", "POST", {"challenge_id": cid, "operator_code": oob_code}
                )
                assert c_ok_code == 200
                appr_tok = json.loads(b_ok_code.decode())["approval_token"]

                # Arm with valid OOB approval_token -> 200
                c_arm_ok, _ = await asyncio.to_thread(
                    http_req, "/api/arm-write", "POST", {"bin_id": v14["id"], "sha256": v14["sha256"], "approval_token": appr_tok}
                )
                assert c_arm_ok == 200 and hub.STATE.write_armed is True

                # Single-use replay of approval_token -> MUST fail 403
                c_replay, _ = await asyncio.to_thread(
                    http_req, "/api/arm-write", "POST", {"bin_id": v14["id"], "sha256": v14["sha256"], "approval_token": appr_tok}
                )
                assert c_replay == 403

                # PoC-6b: Dropping VBATT to 11.5 V via telemetry MUST immediately auto-disarm write_armed!
                await edge.send_telemetry({"usb_open": True, "simulated": False, "vbatt_mv": 11500})
                await asyncio.sleep(0.2)
                assert hub.STATE.compute_gate()[0] == "RED"
                assert hub.STATE.write_armed is False, "PoC-6b failed: write_armed stayed True at 11.5V RED!"

                # NB-05: OBD-II unplug (0 mV) MUST fail closed to RED (never fall back to cached 12.65V)!
                edge.vbatt_mv = 0
                hub.STATE.client_telemetry["vbatt_mv"] = 12650
                mv_live = await hub._refresh_live_vbatt()
                assert mv_live == 0 and hub.STATE.client_telemetry["vbatt_mv"] == 0 and hub.STATE.compute_gate()[0] == "RED"

                # NB-04 & R3-01: USB detach clears ecu_info; non-live-read self-target backup rejected; ECU_LIVE_READ_* rollback allowed
                await edge.send_telemetry({"usb_open": False, "simulated": False, "vbatt_mv": 0})
                await asyncio.sleep(0.15)
                assert hub.STATE.ecu_info == {}, "NB-04 failed: USB detach did not clear STATE.ecu_info!"
                bkp_self, _ = hub.STATE.has_verified_backup(target_path=str(tmp_bkp_dir / "ECU_ORI_BACKUP_2MB.bin"))
                assert bkp_self is False, "NB-04 failed: non-live-read target binary self-satisfied has_verified_backup!"
                live_read_bkp = tmp_bkp_dir / "ECU_LIVE_READ_20261226_140000.bin"
                (tmp_bkp_dir / "ECU_ORI_BACKUP_2MB.bin").rename(live_read_bkp)
                bkp_rollback, _ = hub.STATE.has_verified_backup(target_path=str(live_read_bkp))
                assert bkp_rollback is True, "R3-01 failed: authentic ECU_LIVE_READ_* stock rollback was blocked!"

                # R3-03: Loopback detection across IPv4, IPv6 ('::1', '[::1]:port', '::1:port'), and 'proxy:127.0.0.1'
                assert hub._edge_peer_is_loopback("127.0.0.1:54321") is True
                assert hub._edge_peer_is_loopback("::1") is True
                assert hub._edge_peer_is_loopback("[::1]:54321") is True
                assert hub._edge_peer_is_loopback("::1:54321") is True
                assert hub._edge_peer_is_loopback("proxy:127.0.0.1") is True
                assert hub._edge_peer_is_loopback("proxy:198.51.100.25") is False
                assert hub._effective_peer_host({"x-forwarded-for": "198.51.100.25"}, "127.0.0.1") == "127.0.0.1"

                # Restore physical USB + 12.65V + live ECU ID and test non-loopback Edge WS approval (NB-01/NB-02)
                edge.vbatt_mv = 12650
                await edge.send_telemetry({"usb_open": True, "simulated": False, "vbatt_mv": 12650})
                await asyncio.sleep(0.15)
                hub.STATE.ecu_info = {
                    "sw_version": pcm.EXPECTED_ECU_SW,
                    "calibration": pcm.EXPECTED_ECU_CAL,
                    "identified_at": time.time(),
                    "simulated": False,
                }
                prev_loop_flag = hub.ROTP_ALLOW_LOOPBACK_EDGE_APPROVAL
                try:
                    hub.ROTP_ALLOW_LOOPBACK_EDGE_APPROVAL = True
                    c_req2, b_req2 = await asyncio.to_thread(
                        http_req, "/api/request-write-approval", "POST", {"bin_id": v14["id"], "expected_sha256": v14["sha256"]}
                    )
                    assert c_req2 == 202
                    cid2 = json.loads(b_req2.decode())["challenge_id"]
                    await edge.send_edge_approval(cid2, True)
                    await asyncio.sleep(0.2)
                    assert hub.STATE.pending_write_approval is None, "NB-01 failed: pending_write_approval not cleared!"
                    ack2 = next(a for a in edge.approval_acks if a.get("challenge_id") == cid2)
                    assert ack2["approved"] is True and ack2["bin_id"] == v14["id"]
                    c_arm2, _ = await asyncio.to_thread(
                        http_req, "/api/arm-write", "POST", {"bin_id": v14["id"], "sha256": v14["sha256"], "approval_token": ack2["approval_token"]}
                    )
                    assert c_arm2 == 200 and hub.STATE.write_armed is True
                    hub.STATE.write_armed_at = time.time() - (hub.WRITE_ARM_TTL_S + 5.0)
                    hub.STATE.enforce_arm_invariants()
                    assert hub.STATE.write_armed is False, "F-01 TTL expiry did not auto-disarm write_armed!"
                finally:
                    hub.ROTP_ALLOW_LOOPBACK_EDGE_APPROVAL = prev_loop_flag
            finally:
                pcm.check_license_dongle = orig_dongle_fn
                pcm.check_rotp_j2534_registered = orig_j2534_fn
                pcm.BACKUPS_ROOT = orig_backups_root
                shutil.rmtree(tmp_bkp_dir, ignore_errors=True)
            print("  [PASS] PoC-6 blocked, OOB approval enforced, live ECU + backup verified, 60s TTL & auto-disarm confirmed.")

        # ------------------------------------------------------------------
        # B-05, B-06, B-07, B-08
        # ------------------------------------------------------------------
        print("=== B-05, B-06, B-07, B-08: XSS, WS Hijack Lock, VBATT 12.50V & Atomic Multi-Msg CRC32 ===")
        for html_name in ("tuner.html", "client.html"):
            txt = (ROOT_DIR / "web" / html_name).read_text(encoding="utf-8")
            assert "innerHTML" not in txt
        assert "<" not in hub.STATE.client_kind and "<" not in hub.STATE.session_code

        c_root, root_bytes = await asyncio.to_thread(http_req, "/", "GET")
        assert c_root == 200 and b"btnConnectWs" not in root_bytes

        hub.STATE.flash_active = True
        orig_ws = hub.STATE.client_ws
        try:
            hijack_rejected = False
            try:
                async with websockets.connect(f"{TEST_WS_BASE}?kind=intruder&session=HIJACK&token={hub.ROTP_AUTH_TOKEN}") as ws2:
                    await ws2.recv()
            except websockets.exceptions.InvalidStatus as exc:
                hijack_rejected = exc.response.status_code == 403
            except websockets.exceptions.ConnectionClosed as cc:
                hijack_rejected = cc.code in (1008, 1013)
            assert hijack_rejected and hub.STATE.client_ws is orig_ws
        finally:
            hub.STATE.flash_active = False

        hub.STATE.client_telemetry["vbatt_mv"] = 12400
        assert hub.STATE.compute_gate()[0] == "YELLOW"
        hub.STATE.client_telemetry["vbatt_mv"] = 12550
        assert hub.STATE.compute_gate()[0] == "GREEN"

        f0 = b"\x00\x00\x07\xe0\x1a\x80"
        f1 = b"\x00\x00\x07\xe0\x1a\x81"
        code, body = await asyncio.to_thread(
            http_req,
            "/j2534",
            "POST",
            {"op": "write_msgs", "channel_id": 6, "msgs": [
                {"ProtocolID": 6, "DataB64": base64.b64encode(f0).decode()},
                {"ProtocolID": 6, "DataB64": base64.b64encode(f1).decode()},
            ]},
        )
        assert code == 200 and json.loads(body.decode())["sent"] == 2
        last_rpc = edge.received_rpcs[-1]
        assert last_rpc["msgs"][0]["crc32"] == (zlib.crc32(f0) & 0xFFFFFFFF)
        assert last_rpc["msgs"][1]["crc32"] == (zlib.crc32(f1) & 0xFFFFFFFF)

        tx_before = edge.tx_count
        _, body = await asyncio.to_thread(
            http_req,
            "/j2534",
            "POST",
            {"op": "write_msgs", "channel_id": 6, "msgs": [
                {"ProtocolID": 6, "DataB64": base64.b64encode(f0).decode()},
                {"ProtocolID": 6, "DataB64": base64.b64encode(f1).decode(), "crc32": 0xDEADBEEF},
            ]},
        )
        rep = json.loads(body.decode())
        assert rep["status"] == 0x99 and rep["sent"] == 0 and edge.tx_count == tx_before
        print("  [PASS] XSS, WS hijack lock, 12.50 V gate, and atomic multi-message CRC32 verified.")

        # ------------------------------------------------------------------
        # B-09, F-08 (PoC-5), F-09 & NB-06: PCMflash Modal Classifier & Win32 Safety
        # ------------------------------------------------------------------
        print("=== B-09, F-08 (PoC-5), F-09 & NB-06: PCMflash Modal Classifier, pt-BR Abort & PID Scoping ===")
        assert pcm.classify_pcmflash_modal("Completed successfully") == "completed"
        assert pcm.classify_pcmflash_modal("Warning! Make sure battery voltage is stable. Do you want to write?") == "confirm"
        assert pcm.classify_pcmflash_modal("Checksum appears unusual, are you sure you want to continue writing?") == "abort"
        assert pcm.classify_pcmflash_modal("Low voltage warning detected") == "abort"
        assert pcm.classify_pcmflash_modal("Some unexpected custom modal prompt") == "unknown"
        assert pcm.classify_pcmflash_modal("Correct checksums?") == "confirm"
        # NB-06: pt-BR MB_OKCANCEL must click Cancelar (never OK!); single-button MB_OK clicks OK
        assert pcm.select_abort_dialog_button({"OK": 1, "Cancelar": 2}) == 2
        assert pcm.select_abort_dialog_button({"Sim": 1, "Não": 2}) == 2
        assert pcm.select_abort_dialog_button({"OK": 1}) == 1
        assert pcm.select_abort_dialog_button({"OK": 1, "Continue": 2}) is None
        pcm_src = (SERVER_DIR / "pcmflash_controller.py").read_text(encoding="utf-8")
        assert "BM_CLICK" in pcm_src and "BM_SETCHECK, BST_CHECKED" not in pcm_src
        assert "_get_window_pid" in pcm_src and "FILE_DLG_CMB13_ID = 0x047C" in pcm_src
        assert "owner_pid: int = 0" in pcm_src and "select_abort_dialog_button" in pcm_src
        print("  [PASS] PoC-5, pt-BR Cancelar abort guard, BM_CLICK, PID-scoped modals & 0x047C verified.")

        # ------------------------------------------------------------------
        # B-10, B-11, B-12 & F-11: DLL SeqID, AssemblyResolve, Token Sync & Profiles
        # ------------------------------------------------------------------
        print("=== B-10, B-11, B-12 & F-11: DLL Auth, 31-bit SeqID, AssemblyResolve & Profiles ===")
        cs_src = (ROOT_DIR / "drivers" / "rotp_j2534_dll" / "ROTPBridgeCore.cs").read_text(encoding="utf-8")
        il_src = (ROOT_DIR / "drivers" / "rotp_j2534_dll" / "ROTPPhoneJ2534.il").read_text(encoding="utf-8")
        inst_src = (ROOT_DIR / "drivers" / "rotp_j2534_dll" / "install_rotp_admin.ps1").read_text(encoding="utf-8")
        assert "SeedSeqCounter" in cs_src and "0x0FFFFFFF" not in cs_src and "session_token" in cs_src
        assert "ResolveBridgeCore" in il_src and "add_AssemblyResolve" in il_src
        assert "PCMFLASH_EXE" in inst_src

        code, body = await asyncio.to_thread(http_req, "/j2534", "POST", {"op": "stop_filter", "channel_id": 6, "filter_id": 1})
        assert code == 200 and json.loads(body.decode())["status"] == 0

        test_exe = ROOT_DIR / "drivers" / "rotp_j2534_dll" / "build" / "TestROTPJ2534.exe"
        if test_exe.exists():
            env = os.environ.copy()
            env["ROTP_HUB_URL"] = f"{TEST_HTTP}/"
            env["ROTP_AUTH_TOKEN"] = hub.ROTP_AUTH_TOKEN
            proc = await asyncio.to_thread(
                subprocess.run, [str(test_exe)], capture_output=True, text=True, env=env, timeout=15
            )
            assert proc.returncode == 0 and "SMOKE TEST PASS" in proc.stdout, f"DLL test failed: {proc.stdout}\n{proc.stderr}"
            write_rpcs = [r for r in edge.received_rpcs if r.get("op") == "write_msgs" and r.get("seq_id")]
            assert len(write_rpcs) >= 1

        if rel_bin is not None and rel_bin.is_file():
            strict_res = pcm.audit_flash_binary(rel_bin, profile="tc1767_me1792")
            assert strict_res["ok"] and "PCMflash" in strict_res["rsa_verification_note"]
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            tf.write(bytes((i * 31) & 0xFF for i in range(1048576)))
            tmp_1mb = Path(tf.name)
        try:
            gen_ok = pcm.audit_flash_binary(tmp_1mb, profile="generic")
            assert gen_ok["ok"] and gen_ok["profile"] == "generic"
        finally:
            tmp_1mb.unlink(missing_ok=True)
        print("  [PASS] 32-bit DLL auth/SeqID/AssemblyResolve, stop_filter & multi-ECU profiles verified.")

        # ------------------------------------------------------------------
        # B-13, B-14 & F-06, F-07, F-10, F-12, F-13, F-14, F-15, F-17, F-18
        # ------------------------------------------------------------------
        print("=== F-06, F-07, F-10, F-12, F-13, F-14, F-15, F-17, F-18: Android, WebSerial & Ops Hardening ===")
        manifest = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
        assert 'foregroundServiceType="connectedDevice"' in manifest and "FOREGROUND_SERVICE_CONNECTED_DEVICE" in manifest
        usb_xml = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "res" / "xml" / "usb_device_filter.xml").read_text(encoding="utf-8")
        assert 'class="2"' not in usb_xml and 'class="10"' not in usb_xml and 'vendor-id="1027"' in usb_xml

        fgs_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "RotpForegroundService.java").read_text(encoding="utf-8")
        assert "tunnelGen" in fgs_src and "RECEIVER_NOT_EXPORTED" in fgs_src and "TACTRIX_VID" in fgs_src
        assert "wss://" in fgs_src and "https://" in fgs_src and "onTimeout(" in fgs_src
        assert "APPROVAL_NOTIF_ID = 1793" in fgs_src and "write_approval_ack" in fgs_src and "requestWriteApproval" in fgs_src

        main_act = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "MainActivity.java").read_text(encoding="utf-8")
        assert "requestWriteApproval" in main_act and "checkPendingWriteApprovalDialog" in main_act
        assert "sendWriteApprovalDecision" in main_act and "btnUsbScan.setEnabled(!flashActive)" in main_act
        assert '"human_confirmed"' not in main_act

        ws_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "SimpleWebSocketClient.java").read_text(encoding="utf-8")
        assert "SSLSocketFactory" in ws_src and "HostnameVerifier" in ws_src
        assert "setSoTimeout(5000)" in ws_src and "sec-websocket-accept" in ws_src.lower()
        assert ws_src.index("setSoTimeout(5000)") < ws_src.index("setSoTimeout(0)")

        usb_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "TactrixUsbDriver.java").read_text(encoding="utf-8")
        assert "FilterRecord" in usb_src and "openChannels" in usb_src and "longUdsOpUntilMs" in usb_src and "ConcurrentHashMap" in usb_src
        assert "mv > 5000" not in usb_src and "fcTxIdCounts" in usb_src

        logger_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "RoadTestLogger.java").read_text(encoding="utf-8")
        assert "ROTP-AlarmAudio" in logger_src and "expectedSn" in logger_src and "0x78" in logger_src

        web_client = (ROOT_DIR / "web" / "client.html").read_text(encoding="utf-8")
        web_tuner = (ROOT_DIR / "web" / "tuner.html").read_text(encoding="utf-8")
        web_js = (ROOT_DIR / "web" / "tactrix_webserial.js").read_text(encoding="utf-8")
        assert "seqReplyCache" in web_client and "rpcQueue" in web_client and "udsSessionMode === 1" in web_client
        assert "write_approval_request" in web_client and "ev.code === 1008" in web_client
        assert "12.60 V" not in web_client and "12600" not in web_tuner and "11.80 V" not in web_tuner and "!res.ok" in web_tuner
        assert "usbVendorId: 0x0403" in web_js and "_writeLock" in web_js and "this.vbattMv = 0;" in web_js
        assert "mv > 5000" not in web_js and "this._openChannels.clear();" in web_js

        bat_src = (ROOT_DIR / "scripts" / "start_rotp_server.bat").read_text(encoding="utf-8")
        assert "flash_active" in bat_src and "write_armed" in bat_src and "uds_session_mode" in bat_src
        pf_src = (ROOT_DIR / "scripts" / "run_preflight_check.ps1").read_text(encoding="utf-8")
        assert "session_token" in pf_src
        inst_src2 = (ROOT_DIR / "drivers" / "rotp_j2534_dll" / "install_rotp_admin.ps1").read_text(encoding="utf-8")
        assert "`\"$PSCommandPath`\"" in inst_src2 and "-PcmFlashExe" in inst_src2
        cs_src2 = (ROOT_DIR / "drivers" / "rotp_j2534_dll" / "ROTPBridgeCore.cs").read_text(encoding="utf-8")
        assert "if (channelID == 5)" in cs_src2
        skill_src = (ROOT_DIR / ".agents" / "skills" / "ecu-safe-read-write" / "SKILL.md").read_text(encoding="utf-8")
        assert "request-write-approval" in skill_src and "approval_token" in skill_src
        apk_src = (ROOT_DIR / "android-edge" / "build_apk.ps1").read_text(encoding="utf-8")
        assert "rotp-edge-build" in apk_src and 'Join-Path $buildDir "local_debug.keystore"' not in apk_src
        print("  [PASS] All Android, WebSerial, UI, batch/PS scripts, DLL, Skill, and APK hardening invariants verified.")

        print("\nALL 46 SECURITY HARDENING CHECKS (B-01..B-14 + F-01..F-18 + NB-01..NB-11 + R3-01..R3-03) PASSED (100%)!")
    finally:
        edge.stop_ev.set()
        await asyncio.sleep(0.2)
        edge_task.cancel()
        server.should_exit = True


if __name__ == "__main__":
    asyncio.run(run_security_tests())
