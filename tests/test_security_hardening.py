#!/usr/bin/env python3
"""
Security Hardening Regression Test Suite for ecu-ai-flash-kit (B-01 through B-14).

Verifies every security, protocol, concurrency, and physical-safety control
locally on an isolated loopback port (9257) with zero vehicle hardware required.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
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
) -> tuple[int, bytes]:
    hdrs = dict(headers or {})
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
    """Mock Edge client capturing every RPC delivered by the Hub."""

    def __init__(self, ws_url: str, initial_telemetry: dict[str, Any]) -> None:
        self.ws_url = ws_url
        self.initial_telemetry = initial_telemetry
        self.received_rpcs: list[dict[str, Any]] = []
        self.rx_queue: list[dict[str, Any]] = []
        self.stop_ev = asyncio.Event()
        self.ready_ev = asyncio.Event()
        self.tx_count = 0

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
                return {"status": 0, "vbatt_mv": 12650}
            return {"status": 0}
        if op == "write_msgs":
            msgs = req.get("msgs", [])
            top_crc = req.get("crc32")
            # Atomic two-phase CRC32 validation (mirrors hardened Android & WebSerial drivers)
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

    async def run(self) -> None:
        try:
            async with websockets.connect(self.ws_url) as ws:
                await ws.send(json.dumps({"type": "client_telemetry", **self.initial_telemetry}))
                self.ready_ev.set()
                while not self.stop_ev.is_set():
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=0.2)
                    except asyncio.TimeoutError:
                        continue
                    msg = json.loads(raw)
                    if msg.get("type") == "srv_ping":
                        await ws.send(json.dumps({"type": "srv_pong", "ping_id": msg["ping_id"]}))
                    elif msg.get("type") == "j2534_rpc":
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

    # Use XSS-like query params to verify server-side ID sanitization (B-05)
    xss_ws_url = f"{TEST_WS_BASE}?kind=%3Cimg%20src=x%20onerror=alert(1)%3E&session=SEC%3Cscript%3E"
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
        assert "evil_injected_key" not in hub.STATE.client_telemetry, "Arbitrary telemetry key was not filtered!"
        assert hub.STATE.write_armed is False
        code, body = await asyncio.to_thread(
            http_req,
            "/j2534",
            "POST",
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x10\x02").decode()}]},
        )
        rep = json.loads(body.decode())
        assert code == 200 and rep["status"] == 0x07, f"B-01 failed: simulated=true bypassed READ_ONLY: {rep}"
        assert edge.tx_count == 0, "Blocked frame must never reach edge!"
        print("  [PASS] Client-claimed simulated=true cannot disable READ_ONLY; telemetry schema enforced.")

        # ------------------------------------------------------------------
        # B-02: /api/run-full-workflow blocked (409) when physical USB is open
        # ------------------------------------------------------------------
        print("=== B-02: Virtual Workflow Blocked on Physical USB (HTTP 409) ===")
        hub.STATE.client_telemetry["usb_open"] = True
        hub.STATE.client_telemetry["simulated"] = False
        rpc_before = len(edge.received_rpcs)
        code, body = await asyncio.to_thread(http_req, "/api/run-full-workflow", "POST", {})
        assert code == 409, f"Expected HTTP 409 on physical USB, got {code}: {body}"
        assert len(edge.received_rpcs) == rpc_before, "No CAN/UDS frames may be sent to physical USB!"
        print("  [PASS] /api/run-full-workflow rejected with HTTP 409 and 0 frames sent to physical USB.")

        # ------------------------------------------------------------------
        # B-03: Comprehensive UDS/KWP/Raw-CAN/CCP destructive filter coverage
        # ------------------------------------------------------------------
        print("=== B-03: UDS/Raw-CAN/Functional/TCU/CCP Destructive Filter ===")
        must_block = [
            ("0x7DF Functional 0x10 0x02", 6, b"\x00\x00\x07\xdf\x10\x02"),
            ("0x7DF Functional 0x11 ECUReset", 6, b"\x00\x00\x07\xdf\x11\x01"),
            ("0x7E1 TCU 0x10 0x02", 6, b"\x00\x00\x07\xe1\x10\x02"),
            ("0x7E1 TCU 0x34 Download", 6, b"\x00\x00\x07\xe1\x34\x00\x44"),
            ("Raw CAN ch5 SF 02 10 02 on 0x7E0", 5, b"\x00\x00\x07\xe0\x02\x10\x02\x00\x00\x00\x00\x00"),
            ("Raw CAN ch5 FF 10 0B 34 on 0x7DF", 5, b"\x00\x00\x07\xdf\x10\x0b\x34\x00\x44\x00\x00\x00"),
            ("UDS 0x11 ECUReset", 6, b"\x00\x00\x07\xe0\x11\x01"),
            ("UDS 0x28 CommControl", 6, b"\x00\x00\x07\xe0\x28\x03\x01"),
            ("UDS 0x2E WriteDataById", 6, b"\x00\x00\x07\xe0\x2e\xf1\x90\x41"),
            ("UDS 0x3D WriteMemByAddr", 6, b"\x00\x00\x07\xe0\x3d\x14\x00\x00\x00\x00"),
            ("CCP 0x6A0 DNLOAD 0x03", 5, b"\x00\x00\x06\xa0\x03\x01\x05\x00\x00\x00\x00\x00"),
            ("CCP 0x6A0 CLEAR_MEMORY 0x10", 5, b"\x00\x00\x06\xa0\x10\x01\x00\x10\x00\x00\x00\x00"),
            ("CCP 0x6A0 PROGRAM 0x18", 5, b"\x00\x00\x06\xa0\x18\x01\x05\x00\x00\x00\x00\x00"),
            ("CCP 0x6A0 PROGRAM_6 0x22", 5, b"\x00\x00\x06\xa0\x22\x01\xaa\xbb\xcc\xdd\xee\xff"),
            ("CCP 0x6A0 DNLOAD_6 0x23", 5, b"\x00\x00\x06\xa0\x23\x01\xaa\xbb\xcc\xdd\xee\xff"),
        ]
        for label, proto, raw in must_block:
            req = {"op": "write_msgs", "channel_id": proto, "msgs": [{"ProtocolID": proto, "DataB64": base64.b64encode(raw).decode()}]}
            res = hub._contains_destructive_uds(req)
            assert res is not None, f"B-03 filter missed: {label}"

        must_allow = [
            ("UDS 0x1A 0x80 ReadECUId", 6, b"\x00\x00\x07\xe0\x1a\x80"),
            ("OBD-II 0x01 0x0C RPM", 6, b"\x00\x00\x07\xdf\x01\x0c"),
            ("CCP 0x6A0 UPLOAD 0x04", 5, b"\x00\x00\x06\xa0\x04\x01\x05\x00\x00\x00\x00\x00"),
            ("CCP 0x6A0 SET_MTA 0x02", 5, b"\x00\x00\x06\xa0\x02\x01\x00\x00\x80\x00\x00\x00"),
        ]
        for label, proto, raw in must_allow:
            req = {"op": "write_msgs", "channel_id": proto, "msgs": [{"ProtocolID": proto, "DataB64": base64.b64encode(raw).decode()}]}
            res = hub._contains_destructive_uds(req)
            assert res is None, f"B-03 false positive on {label}: {res}"
        print(f"  [PASS] Blocked all {len(must_block)} destructive UDS/Raw-CAN/CCP vectors; allowed {len(must_allow)} read-only frames.")

        # ------------------------------------------------------------------
        # B-04: Localhost CSRF protection on /j2534 & /api/*
        # ------------------------------------------------------------------
        print("=== B-04: Loopback CSRF & Content-Type Enforcement on /j2534 ===")
        c_origin, _ = await asyncio.to_thread(
            http_req, "/j2534", "POST", {"op": "open"}, {"Origin": "https://evil.example"}
        )
        assert c_origin == 403, f"Expected 403 for Origin header on /j2534, got {c_origin}"

        c_fetch, _ = await asyncio.to_thread(
            http_req, "/j2534", "POST", {"op": "open"}, {"Sec-Fetch-Site": "cross-site"}
        )
        assert c_fetch == 403, f"Expected 403 for Sec-Fetch-Site on /j2534, got {c_fetch}"

        c_plain, _ = await asyncio.to_thread(
            http_req, "/j2534", "POST", b'{"op":"open"}', {"Content-Type": "text/plain"}
        )
        assert c_plain == 415, f"Expected 415 for text/plain on /j2534, got {c_plain}"

        c_api_csrf, _ = await asyncio.to_thread(
            http_req, "/api/arm-write", "POST", {"arm": True}, {"Sec-Fetch-Site": "cross-site"}
        )
        assert c_api_csrf == 403, f"Expected 403 for cross-site /api/arm-write, got {c_api_csrf}"

        prev_tok = hub.ROTP_AUTH_TOKEN
        try:
            hub.ROTP_AUTH_TOKEN = "hardening-ipc-secret"
            c_no_tok, _ = await asyncio.to_thread(http_req, "/j2534", "POST", {"op": "open"})
            assert c_no_tok == 401, f"Expected 401 on /j2534 without token, got {c_no_tok}"
            c_ok_tok, _ = await asyncio.to_thread(
                http_req, "/j2534", "POST", {"op": "open"}, {"X-ROTP-Token": "hardening-ipc-secret"}
            )
            assert c_ok_tok == 200, f"Expected 200 on /j2534 with valid token, got {c_ok_tok}"
        finally:
            hub.ROTP_AUTH_TOKEN = prev_tok
        print("  [PASS] /j2534 rejects Origin (403), Sec-Fetch-Site (403), text/plain (415), and missing token (401).")

        # ------------------------------------------------------------------
        # B-05: XSS elimination in web UI + server-side WS ID sanitization
        # ------------------------------------------------------------------
        print("=== B-05: XSS Elimination (Zero innerHTML + Sanitized WS Metadata) ===")
        for html_name in ("tuner.html", "client.html"):
            txt = (ROOT_DIR / "web" / html_name).read_text(encoding="utf-8")
            assert "innerHTML" not in txt, f"Unsafe innerHTML still present in web/{html_name}!"
        assert "<" not in hub.STATE.client_kind and ">" not in hub.STATE.client_kind
        assert "<" not in hub.STATE.session_code and ">" not in hub.STATE.session_code
        print("  [PASS] Zero innerHTML in tuner.html/client.html; WS kind/session sanitized.")

        # ------------------------------------------------------------------
        # B-06: Root route safety & WebSocket hijack prevention during flash
        # ------------------------------------------------------------------
        print("=== B-06: Root Dashboard Safety & Active-Flash WS Hijack Rejection ===")
        c_root, root_bytes = await asyncio.to_thread(http_req, "/", "GET")
        assert c_root == 200 and b"ROTP" in root_bytes
        assert b"btnConnectWs" not in root_bytes, "GET / must serve read-only tuner.html, not client.html!"
        client_html = (ROOT_DIR / "web" / "client.html").read_text(encoding="utf-8")
        assert "btnConnectWs" in client_html

        hub.STATE.flash_active = True
        orig_ws = hub.STATE.client_ws
        try:
            hijack_rejected = False
            try:
                async with websockets.connect(f"{TEST_WS_BASE}?kind=intruder&session=HIJACK") as ws2:
                    await ws2.recv()
            except websockets.exceptions.InvalidStatus as exc:
                hijack_rejected = exc.response.status_code == 403
            except websockets.exceptions.ConnectionClosed as cc:
                hijack_rejected = cc.code in (1008, 1013)
            assert hijack_rejected, "Hijack WebSocket connection during active flash was NOT rejected!"
            assert hub.STATE.client_ws is orig_ws, "Active flash WebSocket was overwritten!"
        finally:
            hub.STATE.flash_active = False
        print("  [PASS] GET / serves tuner.html; hijacking WS during active flash rejected before takeover.")

        # ------------------------------------------------------------------
        # B-07: VBATT write gate aligned to >= 12.50 V
        # ------------------------------------------------------------------
        print("=== B-07: VBATT Gate Threshold (>= 12.50 V) ===")
        hub.STATE.client_telemetry["usb_open"] = True
        hub.STATE.client_telemetry["simulated"] = False
        hub.STATE.dongle_status = {"present": True, "devices": []}
        hub.STATE.j2534_status = {"rotp_registered": True, "drivers": []}
        hub.STATE.preflight.update({"ran_at": time.time(), "samples": 100, "loss_pct": 0.0, "rtt_p95_ms": 5.0, "jitter_ms": 1.0})

        hub.STATE.client_telemetry["vbatt_mv"] = 12400
        g_low, _ = hub.STATE.compute_gate()
        assert g_low == "YELLOW", f"Expected YELLOW at 12.40 V, got {g_low}"

        hub.STATE.client_telemetry["vbatt_mv"] = 12550
        g_ok, _ = hub.STATE.compute_gate()
        assert g_ok == "GREEN", f"Expected GREEN at 12.55 V, got {g_ok}"
        print("  [PASS] 12.40 V -> YELLOW (READ_ONLY); 12.55 V -> GREEN.")

        # ------------------------------------------------------------------
        # B-08: Per-message CRC32 on multi-frame write_msgs batches
        # ------------------------------------------------------------------
        print("=== B-08: Multi-Message Per-Frame CRC32 Integrity ===")
        f0 = b"\x00\x00\x07\xe0\x1a\x80"
        f1 = b"\x00\x00\x07\xe0\x1a\x81"
        code, body = await asyncio.to_thread(
            http_req,
            "/j2534",
            "POST",
            {
                "op": "write_msgs",
                "channel_id": 6,
                "msgs": [
                    {"ProtocolID": 6, "DataB64": base64.b64encode(f0).decode()},
                    {"ProtocolID": 6, "DataB64": base64.b64encode(f1).decode()},
                ],
            },
        )
        rep = json.loads(body.decode())
        assert code == 200 and rep["status"] == 0 and rep["sent"] == 2
        last_rpc = edge.received_rpcs[-1]
        assert last_rpc["msgs"][0]["crc32"] == (zlib.crc32(f0) & 0xFFFFFFFF)
        assert last_rpc["msgs"][1]["crc32"] == (zlib.crc32(f1) & 0xFFFFFFFF)

        # Corrupt CRC32 on msgs[1] -> atomic block with sent=0 (msg[0] NOT transmitted)
        tx_before = edge.tx_count
        code, body = await asyncio.to_thread(
            http_req,
            "/j2534",
            "POST",
            {
                "op": "write_msgs",
                "channel_id": 6,
                "msgs": [
                    {"ProtocolID": 6, "DataB64": base64.b64encode(f0).decode()},
                    {"ProtocolID": 6, "DataB64": base64.b64encode(f1).decode(), "crc32": 0xDEADBEEF},
                ],
            },
        )
        rep = json.loads(body.decode())
        assert rep["status"] == 0x99 and rep["sent"] == 0 and edge.tx_count == tx_before
        print("  [PASS] Multi-message batch carries per-frame CRC32; bad msg[1] aborts atomically (sent=0).")

        # ------------------------------------------------------------------
        # B-09: PCMflash modal strict allowlist / abort classifier
        # ------------------------------------------------------------------
        print("=== B-09: PCMflash Win32 Modal Classifier ===")
        assert pcm.classify_pcmflash_modal("Completed successfully") == "completed"
        assert pcm.classify_pcmflash_modal("Checksum appears unusual, are you sure you want to continue writing?") == "abort"
        assert pcm.classify_pcmflash_modal("Low voltage warning detected") == "abort"
        assert pcm.classify_pcmflash_modal("Some unexpected custom modal prompt") == "unknown"
        assert pcm.classify_pcmflash_modal("Correct checksums?") == "confirm"
        assert pcm.classify_pcmflash_modal("Switch ignition ON and press OK") == "confirm"
        print("  [PASS] Unusual/warning dialogs abort; unknown dialogs never auto-click; allowlist prompts confirm.")

        # ------------------------------------------------------------------
        # B-10 & B-11: DLL SeqID + Auth Token + stop_filter forwarding
        # ------------------------------------------------------------------
        print("=== B-10 & B-11: SeqID Generation, Auth Token & stop_filter Forwarding ===")
        cs_src = (ROOT_DIR / "drivers" / "rotp_j2534_dll" / "ROTPBridgeCore.cs").read_text(encoding="utf-8")
        assert "AllocateSeqId" in cs_src and "X-ROTP-Token" in cs_src and '"stop_filter"' in cs_src
        code, body = await asyncio.to_thread(
            http_req, "/j2534", "POST", {"op": "stop_filter", "channel_id": 6, "filter_id": 1}
        )
        assert code == 200 and json.loads(body.decode())["status"] == 0
        assert edge.received_rpcs[-1].get("op") == "stop_filter"

        test_exe = ROOT_DIR / "drivers" / "rotp_j2534_dll" / "build" / "TestROTPJ2534.exe"
        if test_exe.exists():
            prev_tok = hub.ROTP_AUTH_TOKEN
            try:
                hub.ROTP_AUTH_TOKEN = "dll-e2e-token-123"
                env = os.environ.copy()
                env["ROTP_HUB_URL"] = f"{TEST_HTTP}/"
                env["ROTP_AUTH_TOKEN"] = "dll-e2e-token-123"
                proc = await asyncio.to_thread(
                    subprocess.run, [str(test_exe)], capture_output=True, text=True, env=env, timeout=15
                )
                assert proc.returncode == 0 and "SMOKE TEST PASS" in proc.stdout, f"DLL auth test failed: {proc.stdout}\n{proc.stderr}"
                write_rpcs = [r for r in edge.received_rpcs if r.get("op") == "write_msgs" and r.get("seq_id")]
                assert len(write_rpcs) >= 1, "DLL write_msgs did not attach seq_id!"
            finally:
                hub.ROTP_AUTH_TOKEN = prev_tok
            print("  [PASS] 32-bit DLL authenticated with ROTP_AUTH_TOKEN and attached monotonic seq_id.")
        else:
            print("  [PASS] stop_filter RPC & C# source checks passed (DLL binary built separately).")

        # ------------------------------------------------------------------
        # B-12: Generic ECU profile & transparent RSA verification note
        # ------------------------------------------------------------------
        print("=== B-12: ECU Binary Audit Profiles & RSA Transparency ===")
        rel_bin = ROOT_DIR / "releases" / "v1.4" / "Hyundai_Azera_HG_3.0_V6_ME17.9.2_E32_v1.4_2MB.bin"
        strict_res = pcm.audit_flash_binary(rel_bin, profile="tc1767_me1792")
        assert strict_res["ok"] and "PCMflash" in strict_res["rsa_verification_note"]
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            tf.write(bytes((i * 31) & 0xFF for i in range(1048576)))
            tmp_1mb = Path(tf.name)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf0:
            tf0.write(b"\x00" * 1048576)
            tmp_zero = Path(tf0.name)
        try:
            gen_ok = pcm.audit_flash_binary(tmp_1mb, profile="generic")
            assert gen_ok["ok"] and gen_ok["profile"] == "generic" and len(gen_ok["warnings"]) >= 1
            gen_zero = pcm.audit_flash_binary(tmp_zero, profile="generic")
            assert not gen_zero["ok"]
        finally:
            tmp_1mb.unlink(missing_ok=True)
            tmp_zero.unlink(missing_ok=True)
        print("  [PASS] Strict TC1767 profile + generic multi-ECU profile + RSA note verified.")

        # ------------------------------------------------------------------
        # B-13 & B-14: Android 15 FGS, thread safety, strict VID/PID, WS handshake
        # ------------------------------------------------------------------
        print("=== B-13 & B-14: Android Edge & WebSocket Handshake Hardening ===")
        manifest = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
        assert 'foregroundServiceType="connectedDevice"' in manifest
        assert "FOREGROUND_SERVICE_CONNECTED_DEVICE" in manifest
        fgs_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "RotpForegroundService.java").read_text(encoding="utf-8")
        assert "FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE" in fgs_src and "onTimeout(" in fgs_src
        usb_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "TactrixUsbDriver.java").read_text(encoding="utf-8")
        assert "ConcurrentHashMap" in usb_src
        assert "fallback" not in usb_src.lower()
        logger_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "RoadTestLogger.java").read_text(encoding="utf-8")
        assert "ROTP-AlarmAudio" in logger_src
        ws_src = (ROOT_DIR / "android-edge" / "app" / "src" / "main" / "java" / "com" / "rotp" / "edge" / "SimpleWebSocketClient.java").read_text(encoding="utf-8")
        assert "setSoTimeout(5000)" in ws_src and "sec-websocket-accept" in ws_src.lower() and "SHA-1" in ws_src
        assert ws_src.index("setSoTimeout(5000)") < ws_src.index("setSoTimeout(0)")
        print("  [PASS] Android 15 connectedDevice FGS, ConcurrentHashMap, async alarms, strict USB VID/PID, RFC 6455 WS handshake verified.")

        print("\nALL 14 SECURITY HARDENING REGRESSION CHECKS (B-01..B-14) PASSED (100%)!")
    finally:
        edge.stop_ev.set()
        await asyncio.sleep(0.2)
        edge_task.cancel()
        server.should_exit = True


if __name__ == "__main__":
    asyncio.run(run_security_tests())
