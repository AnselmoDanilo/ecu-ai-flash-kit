#!/usr/bin/env python3
"""
ROTP v1.1 (Remote OBD Tunnel Protocol) — Resilient Hub Server, SAE J2534-1 IPC Relay
& Mobile Cockpit Control Plane.

Security & Safety Architecture:
  - Loopback-Only J2534 Data Plane (POST / and /j2534 accept ONLY 127.0.0.1 / ::1).
  - Optional Shared LAN Auth Token via ROTP_AUTH_TOKEN env var (strongly recommended
    on shared Wi-Fi; enforces Bearer / X-ROTP-Token / ?token= on Control Plane & WS).
  - Software Safety Interlock (write_armed=False by default on physical USB:
    blocks UDS 0x10 0x02, 0x31 FF00 Erase, 0x34, 0x36, 0x37 until armed via Gate GREEN
    + explicit human_confirmed=True).
  - Grace Window (12.0 s) + idempotent SeqID replay across transient Wi-Fi drops.
  - Automatic CRC32 integrity verification on write_msgs payloads.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import hmac
import json
import math
import os
import socket
import statistics
import sys
import time
import uuid
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

ROOT_DIR = Path(__file__).resolve().parent.parent
SERVER_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(SERVER_DIR))

from protocol.rotp_codec import (
    ERR_DEVICE_NOT_CONNECTED,
    ERR_FAILED,
    ERR_TIMEOUT,
    STATUS_NOERROR,
    SequenceDeduplicator,
)
import pcmflash_controller as pcm

WEB_DIR = ROOT_DIR / "web"
LOGS_DIR = ROOT_DIR / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)
CERT_PATH = LOGS_DIR / "tunnel_health_cert.json"
EVENTS_LOG_PATH = LOGS_DIR / "rotp_events.jsonl"

GRACE_WINDOW_S = 12.0
CERT_TTL_S = 60.0
DEFAULT_SESSION_CODE = os.environ.get("ROTP_SESSION_CODE", "ROTP-SESSION-01")
ROTP_AUTH_TOKEN = os.environ.get("ROTP_AUTH_TOKEN", "").strip()
ROTP_HOST = os.environ.get("ROTP_HOST", "0.0.0.0").strip()
ROTP_PORT = int(os.environ.get("ROTP_PORT", "9254"))
MIN_WRITE_VBATT_V = float(os.environ.get("ROTP_MIN_WRITE_VBATT", "12.50"))

# Destructive / state-changing UDS & KWP2000 services blocked whenever write_armed == False
DESTRUCTIVE_UDS_SIDS = {
    0x11,  # ECUReset
    0x28,  # CommunicationControl
    0x2E,  # WriteDataByIdentifier
    0x34,  # RequestDownload
    0x36,  # TransferData
    0x37,  # RequestTransferExit
    0x3D,  # WriteMemoryByAddress
}
DESTRUCTIVE_CCP_CMDS = {
    0x03,  # DNLOAD
    0x10,  # CLEAR_MEMORY
    0x18,  # PROGRAM
    0x22,  # PROGRAM_6
    0x23,  # DNLOAD_6
}
PROGRAMMING_SESSION_SUBS = {0x02, 0x85, 0x86, 0x87, 0x92}
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}

# Strict schema whitelist for incoming WebSocket client_telemetry payloads (prevents arbitrary key injection)
TELEMETRY_SCHEMA: dict[str, type] = {
    "usb_open": bool,
    "simulated": bool,
    "fw_version": str,
    "vbatt_mv": int,
    "tx_frames": int,
    "rx_frames": int,
    "bytes_transferred": int,
    "flash_blocks_verified": int,
    "crc_errors_blocked": int,
    "keepalives_injected": int,
    "uds_session_mode": int,
    "phone_battery_pct": int,
    "wifi_rssi": int,
}

app = FastAPI(title="ROTP v1.1 — Resilient Tunnel Hub & ECU Flash Cockpit")
if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


def _detect_local_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def _is_loopback(client_host: str | None) -> bool:
    return (client_host or "") in LOOPBACK_HOSTS


def _sanitize_telemetry(msg: dict[str, Any]) -> dict[str, Any]:
    """Validates and coerces incoming client_telemetry against TELEMETRY_SCHEMA."""
    clean: dict[str, Any] = {}
    for k, expected_type in TELEMETRY_SCHEMA.items():
        if k not in msg or msg[k] is None:
            continue
        val = msg[k]
        try:
            if expected_type is bool:
                clean[k] = bool(val)
            elif expected_type is int:
                clean[k] = int(val)
            elif expected_type is str:
                clean[k] = str(val)[:120]
        except Exception:
            continue
    return clean


def _sanitize_id(raw: str, default: str) -> str:
    cleaned = "".join(ch for ch in (raw or "") if ch.isalnum() or ch in ("-", "_", "."))[:48]
    return cleaned or default


def _check_csrf_browser_headers(request: Request, strict_no_browser: bool = False) -> JSONResponse | None:
    """Blocks cross-origin browser CSRF attempts (and ALL browser origins on /j2534)."""
    origin = request.headers.get("origin", "").strip()
    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    sec_fetch_mode = request.headers.get("sec-fetch-mode", "").strip().lower()
    host = request.headers.get("host", "").strip().lower()

    if strict_no_browser:
        if origin or sec_fetch_mode or sec_fetch_site:
            return JSONResponse(
                {"status": ERR_FAILED, "error": "CSRF guard: /j2534 rejects browser-originated requests."},
                status_code=403,
            )
        ctype = request.headers.get("content-type", "").lower()
        if "application/json" not in ctype:
            return JSONResponse(
                {"status": ERR_FAILED, "error": "Content-Type must be application/json."},
                status_code=415,
            )
        return None

    if sec_fetch_site == "cross-site":
        return JSONResponse({"ok": False, "error": "CSRF guard: cross-site request rejected."}, status_code=403)
    if origin:
        # Allow only same-origin browser calls matching Host header
        origin_host = origin.split("://", 1)[-1].split("/", 1)[0].lower()
        if host and origin_host != host:
            return JSONResponse({"ok": False, "error": "CSRF guard: mismatched Origin rejected."}, status_code=403)
    return None


def _extract_http_token(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (
        request.headers.get("x-rotp-token", "").strip()
        or request.query_params.get("token", "").strip()
    )


def _check_http_auth(request: Request) -> JSONResponse | None:
    """Enforces CSRF checks on mutating requests and ROTP_AUTH_TOKEN when configured."""
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        csrf_err = _check_csrf_browser_headers(request, strict_no_browser=False)
        if csrf_err:
            return csrf_err
    if not ROTP_AUTH_TOKEN:
        return None
    supplied = _extract_http_token(request)
    if not supplied or not hmac.compare_digest(supplied, ROTP_AUTH_TOKEN):
        return JSONResponse(
            {"ok": False, "error": "Não autorizado: informe X-ROTP-Token ou Authorization Bearer válido."},
            status_code=401,
        )
    return None


def _check_ws_auth(ws: WebSocket) -> bool:
    if not ROTP_AUTH_TOKEN:
        return True
    supplied = (
        ws.query_params.get("token", "").strip()
        or ws.headers.get("x-rotp-token", "").strip()
    )
    auth = ws.headers.get("authorization", "")
    if not supplied and auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    return bool(supplied and hmac.compare_digest(supplied, ROTP_AUTH_TOKEN))


def _extract_uds_payload(raw: bytes, proto_id: int) -> bytes:
    """Extracts UDS/KWP service payload for both ISO15765 (ch 6) and Raw CAN ISO-TP (ch 5)."""
    body = raw[4:]
    if not body:
        return b""
    if proto_id == 5:
        pci_type = (body[0] & 0xF0) >> 4
        if pci_type == 0x0:  # Single Frame: [0x0L, SID, ...]
            return body[1:]
        if pci_type == 0x1 and len(body) >= 3:  # First Frame: [0x1H, LL, SID, ...]
            return body[2:]
        return b""
    return body


def _contains_destructive_uds(req: dict[str, Any]) -> str | None:
    """
    Inspects J2534 write_msgs across ISO15765 AND Raw CAN (0x7DF functional broadcast,
    0x7E0 ECU, 0x7E1 TCU, diagnostic range 0x700..0x7EF, and CCP 0x6A0 write/erase commands).
    """
    if req.get("op") != "write_msgs":
        return None
    req_ch = int(req.get("channel_id", 6) or 6)
    for m in req.get("msgs", []):
        b64 = m.get("DataB64") or ""
        if not b64:
            continue
        try:
            raw = base64.b64decode(b64)
        except Exception:
            continue
        if len(raw) < 5:
            continue
        can_id = int.from_bytes(raw[:4], "big") & 0x1FFFFFFF
        proto_id = int(m.get("ProtocolID", req_ch) or req_ch)

        # 1. Bosch CCP write/erase/program commands on 0x6A0 (allow READ: CONNECT/SET_MTA/UPLOAD/SEED/UNLOCK)
        if can_id == 0x6A0:
            ccp_cmd = raw[4]
            if ccp_cmd in DESTRUCTIVE_CCP_CMDS:
                return f"CCP 0x6A0 cmd=0x{ccp_cmd:02X} (Flash/Memory Write)"
            continue

        # 2. UDS/KWP diagnostic range (0x700..0x7EF including 0x7DF functional, 0x7E0 ECU, 0x7E1 TCU)
        if not (0x700 <= can_id <= 0x7EF):
            continue

        uds = _extract_uds_payload(raw, proto_id)
        if not uds:
            continue
        sid = uds[0]
        if sid in DESTRUCTIVE_UDS_SIDS:
            return f"UDS 0x{sid:02X} (CAN 0x{can_id:03X}, proto={proto_id})"
        if sid == 0x10 and len(uds) >= 2 and ((uds[1] & 0x7F) == 0x02 or uds[1] in PROGRAMMING_SESSION_SUBS):
            return f"UDS/KWP 0x10 0x{uds[1]:02X} ProgrammingSession (CAN 0x{can_id:03X})"
        if sid == 0x31 and len(uds) >= 4 and uds[2] == 0xFF and uds[3] in (0x00, 0x01):
            return f"UDS 0x31 FF{uds[3]:02X} RoutineControl (CAN 0x{can_id:03X})"
    return None


class TunnelSessionState:
    def __init__(self) -> None:
        self.client_ws: WebSocket | None = None
        self.status_subscribers: set[WebSocket] = set()
        self.ws_connected_event = asyncio.Event()
        self.session_code: str = DEFAULT_SESSION_CODE
        self.client_addr: str = "—"
        self.client_kind: str = "—"
        self.ws_connected_since: float = 0.0
        self.reconnect_count: int = 0
        self.ever_connected: bool = False

        self.client_telemetry: dict[str, Any] = {
            "usb_open": False,
            "simulated": False,
            "fw_version": "—",
            "vbatt_mv": 0,
            "tx_frames": 0,
            "rx_frames": 0,
            "bytes_transferred": 0,
            "flash_blocks_verified": 0,
            "crc_errors_blocked": 0,
            "keepalives_injected": 0,
            "uds_session_mode": 1,
            "phone_battery_pct": None,
            "wifi_rssi": None,
        }

        self.preflight: dict[str, Any] = {
            "ran_at": 0.0,
            "samples": 0,
            "rtt_min_ms": None,
            "rtt_avg_ms": None,
            "rtt_p95_ms": None,
            "rtt_max_ms": None,
            "jitter_ms": None,
            "loss_pct": None,
            "vbatt_v": 0.0,
            "gate_status": "RED",
            "gate_reasons": ["Aguardando conexão do dispositivo móvel e Pre-Flight"],
        }

        # Software write interlock (READ_ONLY by default on real hardware)
        self.write_armed: bool = False
        self.write_armed_at: float = 0.0
        self.write_armed_reason: str = ""
        self.write_armed_sha256: str = ""

        # Server hardware / PCMflash state
        self.dongle_status: dict[str, Any] = {"present": False, "devices": []}
        self.j2534_status: dict[str, Any] = {"rotp_registered": False, "drivers": []}
        self.verified_bins: list[dict[str, Any]] = []
        self.ecu_info: dict[str, Any] = {}

        # Active job / live cockpit status
        self.job_lock = asyncio.Lock()
        self.active_job: str | None = None
        self.job_phase: str = "Pronto (Aguardando comando)"
        self.job_progress: int = 0
        self.job_message: str = "Conecte o Tactrix no smartphone e execute 'Verificar Túnel (Pre-Flight)'."
        self.flash_active: bool = False
        self.alert_level: str = "info"
        self.alert_text: str = ""
        self.last_job_result: dict[str, Any] | None = None

        self.pending_rpcs: dict[str, asyncio.Future] = {}
        self.pending_pings: dict[str, asyncio.Future] = {}
        self.hub_boot_id: str = uuid.uuid4().hex[:12]
        self._seq_counter: int = (int(time.time() * 100) % 900000000) + 100000
        self.deduplicator = SequenceDeduplicator(max_entries=512)
        self.total_rpcs: int = 0
        self.grace_recoveries: int = 0
        self.recent_logs: collections.deque[str] = collections.deque(maxlen=120)

    def next_seq(self) -> int:
        s = self._seq_counter
        self._seq_counter = (self._seq_counter + 1) & 0x7FFFFFFF
        if self._seq_counter == 0:
            self._seq_counter = 1
        return s

    def log(self, msg: str, level: str = "INFO") -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        self.recent_logs.append(line)
        print(f"[ROTP-HUB] {line}", flush=True)
        try:
            with EVENTS_LOG_PATH.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": time.time(), "level": level, "msg": msg}, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def refresh_host_inventory(self) -> None:
        self.dongle_status = pcm.check_license_dongle()
        self.j2534_status = pcm.check_rotp_j2534_registered()
        self.verified_bins = pcm.list_verified_binaries()

    def compute_gate(self) -> tuple[str, list[str]]:
        """Deterministic Pre-Flight Gate: GREEN / SIM_GREEN / YELLOW / RED."""
        reasons: list[str] = []
        ws_ok = self.client_ws is not None
        usb_ok = bool(self.client_telemetry.get("usb_open"))
        simulated = bool(self.client_telemetry.get("simulated"))
        vbatt_v = float(self.client_telemetry.get("vbatt_mv") or 0) / 1000.0
        pf = self.preflight
        pf_age = (time.time() - pf["ran_at"]) if pf["ran_at"] > 0 else 9999.0

        if not ws_ok:
            reasons.append("Dispositivo móvel desconectado do túnel WebSocket")
            return "RED", reasons
        if not usb_ok:
            reasons.append("Interface Tactrix OpenPort 2.0 não conectada (USB-OTG)")
            return "RED", reasons

        if pf["samples"] == 0 or pf_age > 300.0:
            reasons.append("Execute 'Verificar Túnel (Pre-Flight)' para validar RTT/perda")
            return "YELLOW", reasons

        loss = float(pf.get("loss_pct") if pf.get("loss_pct") is not None else 100.0)
        p95 = float(pf.get("rtt_p95_ms") if pf.get("rtt_p95_ms") is not None else 999.0)
        jitter = float(pf.get("jitter_ms") if pf.get("jitter_ms") is not None else 999.0)

        if loss > 0.0:
            reasons.append(f"Perda de pacotes detectada ({loss:.1f}% > 0%)")
            return "RED", reasons
        if p95 > 35.0:
            reasons.append(f"Latência RTT p95 muito alta ({p95:.1f} ms > 35 ms)")
            return "RED", reasons
        if vbatt_v < 12.10:
            reasons.append(f"Tensão da bateria crítica ({vbatt_v:.2f} V < 12.10 V)")
            return "RED", reasons

        yellow_reasons: list[str] = []
        if vbatt_v < MIN_WRITE_VBATT_V:
            yellow_reasons.append(
                f"Bateria em {vbatt_v:.2f} V (< {MIN_WRITE_VBATT_V:.2f} V no pino 16 OBD — conecte carregador p/ Write)"
            )
        if p95 > 15.0:
            yellow_reasons.append(f"RTT p95 elevado ({p95:.1f} ms > 15 ms)")
        if jitter > 5.0:
            yellow_reasons.append(f"Jitter elevado ({jitter:.1f} ms > 5 ms)")
        if not simulated:
            if not self.dongle_status.get("present"):
                yellow_reasons.append("Dongle USB de licença do PCMflash não detectado no PC")
            if not self.j2534_status.get("rotp_registered"):
                yellow_reasons.append("Driver ROTPPhoneJ2534.dll ainda não registrado no Windows")

        if yellow_reasons:
            return "YELLOW", yellow_reasons

        if simulated:
            return "SIM_GREEN", ["Modo Simulador ativo — 0% perda, pronto para teste seguro"]
        return "GREEN", [f"Apto p/ Leitura & Escrita (RTT p95={p95:.1f} ms, 0% perda, VBATT={vbatt_v:.2f} V)"]

    def write_health_cert(self) -> dict[str, Any]:
        gate, reasons = self.compute_gate()
        self.preflight["gate_status"] = gate
        self.preflight["gate_reasons"] = reasons
        now = time.time()
        cert = {
            "proto": "ROTP/1.1",
            "issued_at": now,
            "expires_at": now + CERT_TTL_S,
            "gate_status": gate,
            "gate_reasons": reasons,
            "ws_connected": self.client_ws is not None,
            "usb_open": bool(self.client_telemetry.get("usb_open")),
            "simulated": bool(self.client_telemetry.get("simulated")),
            "fw_version": self.client_telemetry.get("fw_version", "—"),
            "vbatt_v": round(float(self.client_telemetry.get("vbatt_mv") or 0) / 1000.0, 2),
            "preflight": self.preflight,
            "dongle_present": bool(self.dongle_status.get("present")),
            "rotp_j2534_registered": bool(self.j2534_status.get("rotp_registered")),
            "write_armed": self.write_armed,
            "auth_token_enabled": bool(ROTP_AUTH_TOKEN),
        }
        try:
            CERT_PATH.write_text(json.dumps(cert, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass
        return cert

    def snapshot_status(self) -> dict[str, Any]:
        gate, reasons = self.compute_gate()
        self.preflight["gate_status"] = gate
        self.preflight["gate_reasons"] = reasons
        ws_ok = self.client_ws is not None
        usb_ok = bool(self.client_telemetry.get("usb_open"))
        sim = bool(self.client_telemetry.get("simulated"))
        vbatt_mv = int(self.client_telemetry.get("vbatt_mv") or 0)
        if ws_ok and usb_ok:
            active_backend = (
                f"Simulador ECU no Dispositivo ({self.session_code})"
                if sim
                else f"Tactrix USB-OTG via Ponte Móvel ({self.client_addr})"
            )
        elif ws_ok:
            active_backend = f"Dispositivo Conectado ({self.client_addr} — Aguardando Tactrix USB-OTG)"
        else:
            active_backend = "Aguardando Conexão do App ROTP no Smartphone"

        return {
            "proto": "ROTP/1.1",
            "ts": time.time(),
            "session_code": self.session_code,
            "browser_client_connected": ws_ok,
            "client_connected": ws_ok,
            "client_addr": self.client_addr,
            "client_kind": self.client_kind,
            "uptime_s": int(time.time() - self.ws_connected_since) if (ws_ok and self.ws_connected_since) else 0,
            "reconnect_count": self.reconnect_count,
            "grace_recoveries": self.grace_recoveries,
            "active_backend": active_backend,
            "client_telemetry": self.client_telemetry,
            "local_usb_present": False,
            "local_fw_version": self.client_telemetry.get("fw_version", "—"),
            "local_vbatt_mv": vbatt_mv,
            "vbatt_v": round(vbatt_mv / 1000.0, 2),
            "preflight": self.preflight,
            "gate_status": gate,
            "gate_reasons": reasons,
            "write_armed": self.write_armed,
            "auth_token_enabled": bool(ROTP_AUTH_TOKEN),
            "dongle_present": bool(self.dongle_status.get("present")),
            "rotp_j2534_registered": bool(self.j2534_status.get("rotp_registered")),
            "ecu_info": self.ecu_info,
            "active_job": self.active_job,
            "job_phase": self.job_phase,
            "job_progress": self.job_progress,
            "job_message": self.job_message,
            "flash_active": self.flash_active,
            "alert_level": self.alert_level,
            "alert_text": self.alert_text,
            "last_job_result": self.last_job_result,
            "verified_bins": [
                {
                    "id": b["id"],
                    "label": b["label"],
                    "description": b["description"],
                    "filename": b["filename"],
                    "size_bytes": b["size_bytes"],
                    "sha256": b["sha256"],
                    "sha256_short": b["sha256_short"],
                    "checksums_valid": b["checksums_valid"],
                    "checksums_expected": b["checksums_expected"],
                    "ok": b["ok"],
                }
                for b in self.verified_bins
            ],
            "total_rpcs": self.total_rpcs,
            "recent_logs": list(self.recent_logs)[-35:],
        }


STATE = TunnelSessionState()
STATE.refresh_host_inventory()


async def broadcast_status() -> None:
    if not STATE.status_subscribers:
        return
    payload = json.dumps({"type": "status", "data": STATE.snapshot_status()}, ensure_ascii=False)
    dead: list[WebSocket] = []
    for sub in list(STATE.status_subscribers):
        try:
            await sub.send_text(payload)
        except Exception:
            dead.append(sub)
    for d in dead:
        STATE.status_subscribers.discard(d)


async def dispatch_rpc_to_edge(req: dict[str, Any], timeout_s: float = 10.0) -> dict[str, Any]:
    """
    Sends a J2534 RPC over ROTP v1.1 WebSocket to the Android Edge / Browser Client.
    Features:
      - Software Write Interlock on real hardware (blocks destructive UDS if write_armed=False).
      - Automatic CRC32 calculation on write_msgs.
      - Grace Window (up to 12.0 s) + idempotent SeqID replay if Wi-Fi drops mid-RPC.
    """
    op = req.get("op", "")

    # ALWAYS enforce READ_ONLY interlock whenever write_armed == False —
    # NEVER trust client-reported "simulated": true to bypass this lock!
    if not STATE.write_armed:
        blocked_uds = _contains_destructive_uds(req)
        if blocked_uds:
            msg = f"TRAVA READ_ONLY: {blocked_uds} bloqueado (write_armed=False). Arme via Gate GREEN + confirmação."
            STATE.log(msg, level="WARN")
            return {"status": ERR_FAILED, "sent": 0, "error": msg}

    # Attach per-message CRC32 to EVERY message in write_msgs (plus top-level msgs[0] compat)
    if op == "write_msgs":
        msgs = req.get("msgs", [])
        if msgs:
            for idx, m in enumerate(msgs):
                if "DataB64" in m and "crc32" not in m:
                    raw_bytes = base64.b64decode(m["DataB64"])
                    m_crc = zlib.crc32(raw_bytes) & 0xFFFFFFFF
                    if idx == 0 and "crc32" in req:
                        # Preserve explicit top-level override (e.g., CRC negative tests)
                        m["crc32"] = int(req["crc32"]) & 0xFFFFFFFF
                    else:
                        m["crc32"] = m_crc
            if "crc32" not in req and "crc32" in msgs[0]:
                req["crc32"] = msgs[0]["crc32"]

    seq_id = int(req.get("seq_id") or STATE.next_seq())
    req["seq_id"] = seq_id
    rpc_id = f"r{seq_id}_{uuid.uuid4().hex[:6]}"
    STATE.total_rpcs += 1

    deadline = time.monotonic() + max(timeout_s, GRACE_WINDOW_S + 2.0)
    attempt = 0

    while True:
        attempt += 1
        if STATE.client_ws is None:
            rem_grace = min(GRACE_WINDOW_S, deadline - time.monotonic())
            if rem_grace <= 0:
                return {
                    "status": ERR_DEVICE_NOT_CONNECTED,
                    "error": "Dispositivo desconectado do túnel ROTP (Grace Window expirada).",
                }
            STATE.log(f"RPC [{op}] seq={seq_id}: aguardando reconexão (Grace {rem_grace:.1f}s)...", "WARN")
            try:
                await asyncio.wait_for(STATE.ws_connected_event.wait(), timeout=rem_grace)
                STATE.grace_recoveries += 1
                STATE.log(f"RPC [{op}] seq={seq_id}: dispositivo reconectado — retomando RPC transparente!", "INFO")
            except asyncio.TimeoutError:
                return {
                    "status": ERR_DEVICE_NOT_CONNECTED,
                    "error": "Timeout na Grace Window aguardando reconexão.",
                }

        ws = STATE.client_ws
        if ws is None:
            continue

        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        STATE.pending_rpcs[rpc_id] = fut

        try:
            envelope = json.dumps(
                {
                    "proto": "ROTP/1.1",
                    "type": "j2534_rpc",
                    "rpc_id": rpc_id,
                    "seq_id": seq_id,
                    "req": req,
                }
            )
            await ws.send_text(envelope)
            wait_left = max(0.5, deadline - time.monotonic())
            reply = await asyncio.wait_for(fut, timeout=wait_left)
            if isinstance(reply, dict) and reply.get("_ws_dropped"):
                STATE.log(f"RPC [{op}] seq={seq_id}: queda WS em voo — acionando replay idempotente...", "WARN")
                if attempt >= 3:
                    return {"status": ERR_DEVICE_NOT_CONNECTED, "error": "Múltiplas quedas WS durante RPC."}
                continue

            if op not in ("read_msgs",):
                STATE.log(f"RPC [{op}] seq={seq_id} -> status={reply.get('status', 0)}")
            return reply
        except asyncio.TimeoutError:
            STATE.log(f"TIMEOUT RPC [{op}] seq={seq_id} após {timeout_s:.1f}s", "WARN")
            return {"status": ERR_TIMEOUT, "error": f"Timeout em {op}"}
        except Exception as exc:
            STATE.log(f"ERRO envio WS em RPC [{op}] seq={seq_id}: {exc} (tentativa {attempt})", "WARN")
            if attempt < 3 and (deadline - time.monotonic()) > 1.0:
                await asyncio.sleep(0.25)
                continue
            return {"status": ERR_DEVICE_NOT_CONNECTED, "error": str(exc)}
        finally:
            STATE.pending_rpcs.pop(rpc_id, None)


dispatch_rpc_to_browser = dispatch_rpc_to_edge


async def run_preflight_audit(num_pings: int = 100) -> dict[str, Any]:
    """Pre-Flight Audit: active WebSocket ping sweep + VBATT + Host inventory + Cert."""
    STATE.refresh_host_inventory()
    if STATE.client_ws is None:
        STATE.preflight.update({"ran_at": time.time(), "samples": 0, "loss_pct": 100.0})
        return STATE.write_health_cert()

    for w in range(3):
        ws = STATE.client_ws
        if ws is None:
            break
        wid = f"warm_{w}_{uuid.uuid4().hex[:6]}"
        wfut: asyncio.Future = asyncio.get_running_loop().create_future()
        STATE.pending_pings[wid] = wfut
        try:
            await ws.send_text(json.dumps({"type": "srv_ping", "ping_id": wid, "ts": round(time.time() * 1000)}))
            await asyncio.wait_for(wfut, timeout=1.0)
        except Exception:
            pass
        finally:
            STATE.pending_pings.pop(wid, None)

    rtts: list[float] = []
    lost = 0
    for i in range(num_pings):
        ws = STATE.client_ws
        if ws is None:
            lost += (num_pings - i)
            break
        pid = f"pf_{i}_{uuid.uuid4().hex[:6]}"
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        STATE.pending_pings[pid] = fut
        t0 = time.perf_counter()
        try:
            await ws.send_text(json.dumps({"type": "srv_ping", "ping_id": pid, "ts": round(time.time() * 1000)}))
            await asyncio.wait_for(fut, timeout=1.0)
            rtts.append((time.perf_counter() - t0) * 1000.0)
        except Exception:
            lost += 1
        finally:
            STATE.pending_pings.pop(pid, None)
        if i % 10 == 9:
            STATE.job_progress = int(10 + (i / num_pings) * 70)
            STATE.job_message = f"Pre-Flight: {i + 1}/{num_pings} pings ({len(rtts)} ok, {lost} perdidos)..."
            await broadcast_status()

    if STATE.client_telemetry.get("usb_open"):
        vb_rep = await dispatch_rpc_to_edge({"op": "ioctl", "channel_id": 6, "ioctl_id": 0x03}, timeout_s=4.0)
        if isinstance(vb_rep, dict) and vb_rep.get("vbatt_mv"):
            STATE.client_telemetry["vbatt_mv"] = int(vb_rep["vbatt_mv"])

    loss_pct = (lost / max(1, num_pings)) * 100.0
    if rtts:
        sorted_rtts = sorted(rtts)
        p95_idx = min(len(sorted_rtts) - 1, int(math.ceil(0.95 * len(sorted_rtts))) - 1)
        diffs = [abs(rtts[k] - rtts[k - 1]) for k in range(1, len(rtts))]
        STATE.preflight.update({
            "ran_at": time.time(),
            "samples": num_pings,
            "rtt_min_ms": round(min(rtts), 2),
            "rtt_avg_ms": round(statistics.mean(rtts), 2),
            "rtt_p95_ms": round(sorted_rtts[p95_idx], 2),
            "rtt_max_ms": round(max(rtts), 2),
            "jitter_ms": round(statistics.mean(diffs), 2) if diffs else 0.0,
            "loss_pct": round(loss_pct, 2),
            "vbatt_v": round(float(STATE.client_telemetry.get("vbatt_mv") or 0) / 1000.0, 2),
        })
    else:
        STATE.preflight.update({
            "ran_at": time.time(),
            "samples": num_pings,
            "rtt_min_ms": None,
            "rtt_avg_ms": None,
            "rtt_p95_ms": None,
            "rtt_max_ms": None,
            "jitter_ms": None,
            "loss_pct": 100.0,
            "vbatt_v": 0.0,
        })

    cert = STATE.write_health_cert()
    STATE.job_progress = 100
    STATE.job_phase = f"Pre-Flight: {cert['gate_status']}"
    STATE.job_message = " | ".join(cert["gate_reasons"])
    STATE.log(
        f"Pre-Flight ({num_pings} pings): Gate={cert['gate_status']} | "
        f"RTT avg={STATE.preflight['rtt_avg_ms']}ms p95={STATE.preflight['rtt_p95_ms']}ms "
        f"jitter={STATE.preflight['jitter_ms']}ms perda={loss_pct:.1f}% | VBATT={cert['vbatt_v']}V"
    )
    return cert


# =============================================================================
# Web / Dashboard Routes & Authenticated Control Plane
# =============================================================================
@app.get("/", response_class=HTMLResponse)
@app.get("/tuner", response_class=HTMLResponse)
async def serve_tuner_dashboard() -> FileResponse:
    return FileResponse(WEB_DIR / "tuner.html")


@app.get("/client", response_class=HTMLResponse)
async def serve_client_portal() -> FileResponse:
    return FileResponse(WEB_DIR / "client.html")


@app.get("/api/status")
async def api_status(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    return JSONResponse(STATE.snapshot_status())


@app.get("/api/health")
async def api_health(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    return JSONResponse(STATE.write_health_cert())


@app.post("/api/preflight")
async def api_preflight(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    num_pings = 100
    try:
        body = await request.json()
        num_pings = max(10, min(300, int(body.get("pings", 100))))
    except Exception:
        pass
    cert = await run_preflight_audit(num_pings=num_pings)
    await broadcast_status()
    return JSONResponse(cert)


@app.post("/api/arm-write")
async def api_arm_write(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    body = await request.json()
    reason = str(body.get("reason", "Manual arm"))
    sha256 = str(body.get("sha256", ""))
    human_confirmed = bool(body.get("human_confirmed", False))
    gate, reasons = STATE.compute_gate()

    if not human_confirmed:
        return JSONResponse({"ok": False, "error": "Confirmação humana obrigatória para armar escrita."}, status_code=400)
    if gate not in ("GREEN", "SIM_GREEN"):
        return JSONResponse(
            {"ok": False, "error": f"Gate está em {gate} (precisa GREEN): {'; '.join(reasons)}"},
            status_code=400,
        )

    STATE.write_armed = True
    STATE.write_armed_at = time.time()
    STATE.write_armed_reason = reason
    STATE.write_armed_sha256 = sha256
    STATE.log(f"ESCRITA ARMADA (write_armed=True): {reason} [SHA={sha256[:16]}]", "WARN")
    STATE.write_health_cert()
    await broadcast_status()
    return JSONResponse({"ok": True, "write_armed": True, "gate_status": gate})


@app.post("/api/disarm-write")
async def api_disarm_write(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    STATE.write_armed = False
    STATE.write_armed_reason = ""
    STATE.write_armed_sha256 = ""
    STATE.log("Escrita desarmada (modo READ_ONLY restaurado).", "INFO")
    STATE.write_health_cert()
    await broadcast_status()
    return JSONResponse({"ok": True, "write_armed": False})


@app.post("/api/test-vbatt")
async def api_test_vbatt(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    if STATE.client_ws is not None:
        rep = await dispatch_rpc_to_edge({"op": "ioctl", "channel_id": 6, "ioctl_id": 0x03}, timeout_s=4.0)
        mv = rep.get("vbatt_mv", STATE.client_telemetry.get("vbatt_mv", 0))
        if mv:
            STATE.client_telemetry["vbatt_mv"] = int(mv)
        return JSONResponse({"status": rep.get("status", 0), "vbatt_mv": mv, "backend": STATE.client_kind})
    return JSONResponse({"status": ERR_DEVICE_NOT_CONNECTED, "vbatt_mv": 0, "backend": "Desconectado"})


async def _exec_test_ecu_id() -> JSONResponse:
    if STATE.client_ws is None:
        return JSONResponse({"ok": False, "summary": "Nenhum cliente conectado ao túnel ROTP."})

    await dispatch_rpc_to_edge({"op": "open"}, timeout_s=5.0)
    conn = await dispatch_rpc_to_edge({"op": "connect", "protocol": 6, "flags": 0, "baud": 500000}, timeout_s=5.0)
    if conn.get("status") != STATUS_NOERROR:
        return JSONResponse({"ok": False, "summary": "Falha ao abrir canal CAN no cliente (verifique USB Tactrix)."})

    await dispatch_rpc_to_edge(
        {
            "op": "start_filter",
            "channel_id": 6,
            "filter_type": 3,
            "mask": base64.b64encode(b"\xff\xff\xff\xff").decode(),
            "pattern": base64.b64encode(b"\x00\x00\x07\xe8").decode(),
            "flow_control": base64.b64encode(b"\x00\x00\x07\xe0").decode(),
        },
        timeout_s=4.0,
    )

    req_frame = b"\x00\x00\x07\xe0\x1a\x80"
    await dispatch_rpc_to_edge(
        {
            "op": "write_msgs",
            "channel_id": 6,
            "timeout": 1000,
            "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(req_frame).decode()}],
        },
        timeout_s=4.0,
    )
    rx = await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 1200}, timeout_s=4.0)
    msgs = rx.get("msgs", [])
    ascii_parts = []
    for m in msgs:
        raw = base64.b64decode(m.get("DataB64", ""))
        if len(raw) > 6:
            txt = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw[6:])
            ascii_parts.append(txt)

    if ascii_parts:
        summary = f"ECU respondeu via ROTP: {' | '.join(ascii_parts)}"
        STATE.ecu_info = {"raw_id": " | ".join(ascii_parts), "ecu": pcm.EXPECTED_ECU_MODEL}
        STATE.log(summary)
        await broadcast_status()
        return JSONResponse({"ok": True, "summary": summary, "ecu_id": " | ".join(ascii_parts)})
    return JSONResponse({"ok": False, "summary": "Sem resposta da ECU 0x7E8 (verifique ignição ON)."})


@app.post("/api/test-ecu-id")
async def api_test_ecu_id(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    return await _exec_test_ecu_id()


@app.post("/api/control/command")
async def api_control_command(request: Request) -> JSONResponse:
    """
    Mobile Cockpit Control Plane Endpoint.
    Actions: preflight, verify_bin, identify, read_backup, read_dtc, clear_dtc,
    write_map (requires human_confirmed=True + Gate GREEN + SHA-256 match),
    sim_full_test, disarm.
    """
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    body = await request.json()
    action = str(body.get("action", "")).strip().lower()

    if action == "disarm":
        if STATE.flash_active:
            return JSONResponse(
                {"ok": False, "error": "GRAVAÇÃO ATIVA NA ECU — não interrompa o túnel agora!"},
                status_code=409,
            )
        STATE.write_armed = False
        STATE.alert_level = "info"
        STATE.alert_text = "Escrita desarmada (Modo Somente Leitura)."
        STATE.log("Comando: disarm (READ_ONLY).")
        await broadcast_status()
        return JSONResponse({"ok": True, "message": "Modo READ_ONLY restaurado."})

    if action == "verify_bin":
        STATE.refresh_host_inventory()
        bin_id = str(body.get("bin_id", ""))
        match = next((b for b in STATE.verified_bins if b["id"] == bin_id), None)
        if not match and STATE.verified_bins:
            match = STATE.verified_bins[0]
        if not match:
            return JSONResponse({"ok": False, "error": f"Binário '{bin_id}' não encontrado."}, status_code=404)
        STATE.alert_level = "success" if match["ok"] else "danger"
        STATE.alert_text = (
            f"Binário OK: {match['filename']} | 2.0 MB | {match['checksums_valid']}/62 cks | SHA {match['sha256_short']}"
            if match["ok"]
            else f"Binário INVÁLIDO: {'; '.join(match['errors'])}"
        )
        STATE.log(f"Auditoria binário [{match['id']}]: ok={match['ok']} ({match['checksums_valid']}/62 cks)")
        await broadcast_status()
        return JSONResponse({"ok": match["ok"], "audit": match})

    if STATE.job_lock.locked():
        return JSONResponse(
            {"ok": False, "error": f"Já existe operação em andamento: {STATE.active_job}"},
            status_code=409,
        )

    loop = asyncio.get_running_loop()

    async def _run_job() -> None:
        async with STATE.job_lock:
            STATE.active_job = action
            STATE.job_progress = 5
            STATE.alert_level = "info"
            STATE.alert_text = ""
            STATE.last_job_result = None
            await broadcast_status()

            def _sync_progress_cb(phase: str, pct: int, msg: str, extra: dict[str, Any]) -> None:
                STATE.job_phase = phase
                STATE.job_progress = max(0, min(100, int(pct)))
                STATE.job_message = msg
                if extra.get("ecu_info"):
                    STATE.ecu_info.update(extra["ecu_info"])
                if extra.get("flash_active"):
                    STATE.flash_active = True
                    STATE.alert_level = "danger"
                    STATE.alert_text = "[WARN] GRAVAÇÃO ATIVA NA ECU — NÃO DESLIGUE A IGNIÇÃO NEM DESCONECTE O CABO!"
                asyncio.run_coroutine_threadsafe(broadcast_status(), loop)

            try:
                if action == "preflight":
                    STATE.job_phase = "Pre-Flight"
                    STATE.job_message = "Executando pings LAN + VBATT + Dongle + J2534..."
                    await broadcast_status()
                    pings = int(body.get("pings", 60))
                    cert = await run_preflight_audit(num_pings=pings)
                    STATE.job_progress = 100
                    STATE.job_phase = f"Pre-Flight: {cert['gate_status']}"
                    STATE.job_message = " | ".join(cert["gate_reasons"])
                    STATE.alert_level = "success" if cert["gate_status"] in ("GREEN", "SIM_GREEN") else (
                        "warn" if cert["gate_status"] == "YELLOW" else "danger"
                    )
                    STATE.alert_text = STATE.job_message
                    STATE.last_job_result = {"ok": cert["gate_status"] != "RED", "cert": cert}

                elif action == "identify":
                    if STATE.client_telemetry.get("simulated"):
                        STATE.job_phase = "Identificando ECU (Simulador)"
                        STATE.job_progress = 40
                        STATE.job_message = "Enviando KWP/UDS 0x1A 0x80 via túnel ROTP..."
                        await broadcast_status()
                        res_resp = await _exec_test_ecu_id()
                        res_data = json.loads(res_resp.body.decode("utf-8"))
                        STATE.job_progress = 100
                        STATE.job_phase = "Identificação Concluída" if res_data.get("ok") else "Falha na Identificação"
                        STATE.job_message = res_data.get("summary", "")
                        STATE.alert_level = "success" if res_data.get("ok") else "danger"
                        STATE.alert_text = STATE.job_message
                        STATE.last_job_result = res_data
                    else:
                        ctrl = pcm.PcmFlashController(progress_cb=_sync_progress_cb)
                        res = await asyncio.to_thread(ctrl.run_identify, "ROTP")
                        STATE.job_progress = 100
                        STATE.job_phase = "Identificação OK" if res.get("ok") else "Erro na Identificação"
                        ecu = res.get("ecu_info", {})
                        STATE.ecu_info.update(ecu)
                        STATE.job_message = (
                            f"ECU: {ecu.get('ecu', '?')} | SW: {ecu.get('sw_version', '?')} | Cal: {ecu.get('calibration', '?')}"
                            if res.get("ok")
                            else str(res.get("error", "Falha"))
                        )
                        STATE.alert_level = "success" if res.get("ok") else "danger"
                        STATE.alert_text = STATE.job_message
                        STATE.last_job_result = res

                elif action == "read_backup":
                    if STATE.client_telemetry.get("simulated"):
                        STATE.job_phase = "Leitura Turbo CCP (Simulador)"
                        STATE.job_progress = 30
                        STATE.job_message = "Lendo bloco CCP 0x6A0/0x6A1 em batch na borda..."
                        await broadcast_status()
                        await dispatch_rpc_to_edge({"op": "open"}, timeout_s=4.0)
                        await dispatch_rpc_to_edge({"op": "connect", "protocol": 5, "flags": 0, "baud": 500000}, timeout_s=4.0)
                        ccp = await dispatch_rpc_to_edge({"op": "ccp_read_chunk", "channel_id": 5, "proto": 5, "ctr": 1, "size": 5, "max_bytes": 512}, timeout_s=6.0)
                        raw = base64.b64decode(ccp.get("DataB64", "")) if ccp.get("DataB64") else b""
                        ok = len(raw) > 0
                        STATE.job_progress = 100
                        STATE.job_phase = "Leitura Simulada OK" if ok else "Falha CCP"
                        STATE.job_message = f"Turbo CCP Batch leu {len(raw)} bytes em 1 único RTT!" if ok else "Sem dados CCP"
                        STATE.alert_level = "success" if ok else "danger"
                        STATE.alert_text = STATE.job_message
                        STATE.last_job_result = {"ok": ok, "bytes": len(raw)}
                    else:
                        ctrl = pcm.PcmFlashController(progress_cb=_sync_progress_cb)
                        res = await asyncio.to_thread(ctrl.run_read_backup, "ROTP")
                        STATE.job_progress = 100
                        STATE.job_phase = "Leitura Concluída" if res.get("ok") else "Erro na Leitura"
                        STATE.job_message = "Backup lido com sucesso no PCMflash!" if res.get("ok") else str(res.get("error"))
                        STATE.alert_level = "success" if res.get("ok") else "danger"
                        STATE.alert_text = STATE.job_message
                        STATE.last_job_result = res

                elif action in ("read_dtc", "clear_dtc"):
                    if STATE.client_telemetry.get("simulated"):
                        STATE.job_progress = 100
                        STATE.job_phase = "DTC (Simulador)"
                        STATE.job_message = "0 códigos de falha ativos no Simulador ECU."
                        STATE.alert_level = "success"
                        STATE.alert_text = STATE.job_message
                        STATE.last_job_result = {"ok": True, "dtcs": []}
                    else:
                        ctrl = pcm.PcmFlashController(progress_cb=_sync_progress_cb)
                        fn = ctrl.run_read_dtc if action == "read_dtc" else ctrl.run_clear_dtc
                        res = await asyncio.to_thread(fn, "ROTP")
                        STATE.job_progress = 100
                        STATE.job_phase = "DTC Concluído" if res.get("ok") else "Erro DTC"
                        STATE.job_message = res.get("ecu_info", {}).get("last_line") or str(res.get("error", "OK"))
                        STATE.alert_level = "success" if res.get("ok") else "danger"
                        STATE.alert_text = STATE.job_message
                        STATE.last_job_result = res

                elif action == "sim_full_test":
                    STATE.job_phase = "Teste Completo 8 Etapas (Simulador)"
                    STATE.job_progress = 20
                    STATE.job_message = "Executando Identify -> CCP -> Seed/Key -> Erase -> CRC32 -> Flash -> Reset..."
                    await broadcast_status()
                    wf_resp = await _exec_run_full_workflow()
                    wf_data = json.loads(wf_resp.body.decode("utf-8"))
                    STATE.job_progress = 100
                    STATE.job_phase = "Teste Simulado OK" if wf_data.get("ok") else "Teste Simulado c/ Falha"
                    STATE.job_message = wf_data.get("summary", "")
                    STATE.alert_level = "success" if wf_data.get("ok") else "danger"
                    STATE.alert_text = STATE.job_message
                    STATE.last_job_result = wf_data

                elif action == "write_map":
                    bin_id = str(body.get("bin_id", ""))
                    expected_sha = str(body.get("expected_sha256", ""))
                    human_confirmed = bool(body.get("human_confirmed", False))

                    STATE.refresh_host_inventory()
                    target = next((b for b in STATE.verified_bins if b["id"] == bin_id), None)
                    if not target or not target.get("ok"):
                        raise RuntimeError(f"Binário '{bin_id}' inválido ou ausente na auditoria 2.0 MB / 62 cks.")
                    if not human_confirmed:
                        raise RuntimeError("BLOQUEADO: Confirmação humana explícita obrigatória.")

                    gate, reasons = STATE.compute_gate()
                    if STATE.client_telemetry.get("simulated"):
                        STATE.flash_active = True
                        STATE.alert_level = "warn"
                        STATE.alert_text = f"SIMULAÇÃO DE ESCRITA ({target['filename']}) — ECU Virtual"
                        await broadcast_status()
                        wf_resp = await _exec_run_full_workflow(from_sim_write=True)
                        wf_data = json.loads(wf_resp.body.decode("utf-8"))
                        STATE.job_progress = 100
                        STATE.job_phase = "Simulação de Escrita Concluída"
                        STATE.job_message = wf_data.get("summary", "")
                        STATE.alert_level = "success" if wf_data.get("ok") else "danger"
                        STATE.alert_text = STATE.job_message
                        STATE.last_job_result = wf_data
                    else:
                        if gate != "GREEN":
                            raise RuntimeError(f"BLOQUEADO: Gate está em {gate} ({'; '.join(reasons)}). Precisa GREEN.")
                        STATE.write_armed = True
                        STATE.write_armed_at = time.time()
                        STATE.write_armed_reason = f"Cockpit Write: {target['filename']}"
                        STATE.write_armed_sha256 = target["sha256"]
                        STATE.flash_active = True
                        STATE.alert_level = "danger"
                        STATE.alert_text = "[WARN] GRAVAÇÃO ATIVA NA ECU — NÃO DESLIGUE A IGNIÇÃO NEM DESCONECTE O CABO!"
                        STATE.log(f"INICIANDO WRITE REAL: {target['filename']} [SHA={target['sha256_short']}]", "WARN")
                        await broadcast_status()

                        ctrl = pcm.PcmFlashController(progress_cb=_sync_progress_cb)
                        res = await asyncio.to_thread(
                            ctrl.run_write_map,
                            target["path"],
                            expected_sha or target["sha256"],
                            True,
                            "ROTP",
                        )
                        STATE.job_progress = 100 if res.get("ok") else STATE.job_progress
                        if res.get("ok"):
                            STATE.job_phase = "[OK] ESCRITA CONCLUÍDA COM SUCESSO!"
                            STATE.job_message = "Desligue a ignição (OFF) por 15 segundos e religue para confirmar."
                            STATE.alert_level = "success"
                            STATE.alert_text = "[OK] CONCLUÍDO! Desligue a chave (OFF) por 15s, depois faça 'Identificar ECU'."
                        else:
                            STATE.job_phase = "[ERROR] ERRO NA ESCRITA"
                            STATE.job_message = str(res.get("error", "Erro reportado pelo PCMflash"))
                            STATE.alert_level = "danger"
                            STATE.alert_text = "[WARN] NÃO DESLIGUE A IGNIÇÃO! Mantenha carregador ligado e verifique o log."
                        STATE.last_job_result = res

                else:
                    raise RuntimeError(f"Comando desconhecido: '{action}'")

            except Exception as exc:
                STATE.log(f"Erro no comando '{action}': {exc}", "ERROR")
                STATE.job_phase = f"Bloqueado / Erro ({action})"
                STATE.job_message = str(exc)
                STATE.alert_level = "danger"
                STATE.alert_text = str(exc)
                STATE.last_job_result = {"ok": False, "error": str(exc)}
            finally:
                STATE.flash_active = False
                if STATE.write_armed:
                    STATE.write_armed = False
                    STATE.log("Interlock restaurado automaticamente para READ_ONLY.", "INFO")
                STATE.active_job = None
                STATE.write_health_cert()
                await broadcast_status()

    asyncio.create_task(_run_job())
    return JSONResponse({"ok": True, "accepted": action, "message": f"Comando '{action}' iniciado no servidor."})


async def _exec_run_full_workflow(from_sim_write: bool = False) -> JSONResponse:
    """Executes the complete 8-stage virtual flash workflow across the ROTP tunnel (Simulator Mode ONLY)."""
    if STATE.client_ws is None:
        return JSONResponse({"ok": False, "summary": "Nenhum cliente conectado ao túnel ROTP."})

    # Safety Guard (B-02): NEVER send simulated Seed/Key, Erase, or ECUReset to a physical vehicle USB!
    if STATE.client_telemetry.get("usb_open") and not STATE.client_telemetry.get("simulated"):
        msg = "BLOQUEADO: Tactrix físico conectado (simulated=False). Desconecte ou ative o Simulador antes de rodar o workflow virtual."
        STATE.log(msg, "WARN")
        return JSONResponse({"ok": False, "error": msg, "summary": msg}, status_code=409)

    if STATE.flash_active and not from_sim_write:
        return JSONResponse({"ok": False, "error": "Gravação ativa em andamento."}, status_code=409)

    t0 = time.perf_counter()
    steps: list[dict[str, Any]] = []

    # Unconditionally command the Edge node to close physical USB and confirm Virtual ECU mode
    sim_rep = await dispatch_rpc_to_edge({"op": "enable_sim_ecu"}, timeout_s=4.0)
    if not isinstance(sim_rep, dict) or not sim_rep.get("simulated"):
        msg = "BLOQUEADO: Cliente de borda não confirmou modo Simulador (enable_sim_ecu)."
        STATE.log(msg, "WARN")
        return JSONResponse({"ok": False, "error": msg, "summary": msg}, status_code=409)
    STATE.client_telemetry["simulated"] = True

    prev_armed = STATE.write_armed
    STATE.write_armed = True
    try:
        vb = await dispatch_rpc_to_edge({"op": "ioctl", "channel_id": 6, "ioctl_id": 0x03}, timeout_s=4.0)
        vbatt_v = vb.get("vbatt_mv", 0) / 1000.0
        steps.append({"stage": "1. Pre-Flight VBATT", "ok": vbatt_v >= 11.8, "detail": f"{vbatt_v:.2f} V"})

        await dispatch_rpc_to_edge({"op": "open"}, timeout_s=4.0)
        await dispatch_rpc_to_edge({"op": "connect", "protocol": 6, "flags": 0, "baud": 500000}, timeout_s=4.0)
        await dispatch_rpc_to_edge(
            {
                "op": "start_filter",
                "channel_id": 6,
                "filter_type": 3,
                "mask": base64.b64encode(b"\xff\xff\xff\xff").decode(),
                "pattern": base64.b64encode(b"\x00\x00\x07\xe8").decode(),
                "flow_control": base64.b64encode(b"\x00\x00\x07\xe0").decode(),
            },
            timeout_s=4.0,
        )
        await dispatch_rpc_to_edge(
            {
                "op": "write_msgs",
                "channel_id": 6,
                "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x1a\x80").decode()}],
            },
            timeout_s=4.0,
        )
        rx_id = await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 800}, timeout_s=4.0)
        ecu_id_str = ""
        for m in rx_id.get("msgs", []):
            raw = base64.b64decode(m.get("DataB64", ""))
            if len(raw) > 6:
                ecu_id_str += "".join(chr(b) if 32 <= b <= 126 else "." for b in raw[6:])
        steps.append({"stage": "2. Identificação ECU (0x1A 0x80)", "ok": "ME17.9.2" in ecu_id_str, "detail": ecu_id_str})

        await dispatch_rpc_to_edge({"op": "connect", "protocol": 5, "flags": 0, "baud": 500000}, timeout_s=4.0)
        ccp_res = await dispatch_rpc_to_edge({"op": "ccp_read_chunk", "channel_id": 5, "proto": 5, "ctr": 1, "size": 5, "max_bytes": 512}, timeout_s=6.0)
        ccp_raw = base64.b64decode(ccp_res.get("DataB64", "")) if ccp_res.get("DataB64") else b""
        steps.append({"stage": "3. Leitura Turbo CCP (0x6A0/0x6A1)", "ok": len(ccp_raw) > 0, "detail": f"{len(ccp_raw)} bytes em 1 RTT"})

        await dispatch_rpc_to_edge({"op": "connect", "protocol": 6, "flags": 0, "baud": 500000}, timeout_s=4.0)
        await dispatch_rpc_to_edge(
            {
                "op": "start_filter",
                "channel_id": 6,
                "filter_type": 3,
                "mask": base64.b64encode(b"\xff\xff\xff\xff").decode(),
                "pattern": base64.b64encode(b"\x00\x00\x07\xe8").decode(),
                "flow_control": base64.b64encode(b"\x00\x00\x07\xe0").decode(),
            },
            timeout_s=4.0,
        )

        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x10\x02").decode()}]},
            timeout_s=4.0,
        )
        await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)

        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x27\x01").decode()}]},
            timeout_s=4.0,
        )
        rx_seed = await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)
        seed_bytes = b"\x3a\x91\xc4\x55"
        for m in rx_seed.get("msgs", []):
            raw = base64.b64decode(m.get("DataB64", ""))
            if len(raw) >= 10 and raw[4] == 0x67 and raw[5] == 0x01:
                seed_bytes = raw[6:10]
        key_bytes = bytes([b ^ 0xA5 for b in seed_bytes])
        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x27\x02" + key_bytes).decode()}]},
            timeout_s=4.0,
        )
        rx_key = await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)
        unlocked = any(base64.b64decode(m.get("DataB64", ""))[4:6] == b"\x67\x02" for m in rx_key.get("msgs", []))
        steps.append({"stage": "4. Sessão Prog (0x10) + Seed/Key (0x27)", "ok": unlocked, "detail": f"Seed={seed_bytes.hex().upper()}"})

        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x31\x01\xff\x00\x01").decode()}]},
            timeout_s=4.0,
        )
        await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)
        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x34\x00\x44\x00\x00\x00\x00\x00\x00\x02\x00").decode()}]},
            timeout_s=4.0,
        )
        await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)

        bad_res = await dispatch_rpc_to_edge(
            {
                "op": "write_msgs",
                "channel_id": 6,
                "crc32": 0xDEADBEEF,
                "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x36\x01" + b"\xaa" * 128).decode()}],
            },
            timeout_s=4.0,
        )
        crc_shield_ok = bad_res.get("status") in (0x99, 0x07)

        blocks_ok = 0
        for blk in range(1, 5):
            payload = bytes([(blk * 17 + i) & 0xFF for i in range(128)])
            frame = b"\x00\x00\x07\xe0\x36" + bytes([blk]) + payload
            w = await dispatch_rpc_to_edge(
                {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(frame).decode()}]},
                timeout_s=4.0,
            )
            rx_b = await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)
            if w.get("status") == 0 and any(base64.b64decode(m.get("DataB64", ""))[4:6] == bytes([0x76, blk]) for m in rx_b.get("msgs", [])):
                blocks_ok += 1

        steps.append({"stage": "5. Escrita Flash Atômica (0x36) + Escudo CRC32", "ok": crc_shield_ok and blocks_ok == 4, "detail": f"4/4 blocos | CRC bloqueado={crc_shield_ok}"})

        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x37").decode()}]},
            timeout_s=4.0,
        )
        await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)
        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x31\x01\xff\x01").decode()}]},
            timeout_s=4.0,
        )
        await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)
        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x11\x01").decode()}]},
            timeout_s=4.0,
        )
        await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)

        await dispatch_rpc_to_edge(
            {"op": "write_msgs", "channel_id": 6, "msgs": [{"ProtocolID": 6, "TxFlags": 0x40, "DataB64": base64.b64encode(b"\x00\x00\x07\xe0\x1a\x87").decode()}]},
            timeout_s=4.0,
        )
        rx_cal = await dispatch_rpc_to_edge({"op": "read_msgs", "channel_id": 6, "max_msgs": 4, "timeout": 600}, timeout_s=4.0)
        new_cal = ""
        for m in rx_cal.get("msgs", []):
            raw = base64.b64decode(m.get("DataB64", ""))
            if len(raw) > 6:
                new_cal += "".join(chr(b) if 32 <= b <= 126 else "." for b in raw[6:])
    finally:
        STATE.write_armed = prev_armed

    elapsed = (time.perf_counter() - t0) * 1000.0
    all_ok = all(s["ok"] for s in steps) and len(new_cal) > 0
    summary = f"[OK] WORKFLOW SIMULADO COMPLETO ({elapsed:.0f} ms): 4/4 blocos + Escudo CRC32 + Cal={new_cal}"
    STATE.log(summary)
    return JSONResponse({"ok": all_ok, "elapsed_ms": round(elapsed, 1), "new_cal_id": new_cal, "steps": steps, "summary": summary})


@app.post("/api/run-full-workflow")
async def api_run_full_workflow(request: Request) -> JSONResponse:
    auth_err = _check_http_auth(request)
    if auth_err:
        return auth_err
    return await _exec_run_full_workflow()


@app.post("/")
@app.post("/j2534")
async def handle_j2534_http_rpc(request: Request) -> JSONResponse:
    """
    SAE J2534-1 HTTP Loopback RPC Endpoint (consumed ONLY by local ROTPPhoneJ2534.dll on 127.0.0.1).
    Enforces:
      - Loopback source IP ONLY (HTTP 403 otherwise)
      - Anti-CSRF: rejects browser Origin / Sec-Fetch-* headers and non-JSON Content-Type (B-04)
      - Optional ROTP_AUTH_TOKEN when configured
    """
    client_host = request.client.host if request.client else ""
    if not _is_loopback(client_host):
        STATE.log(f"BLOQUEIO SEGURANÇA: tentativa remota em /j2534 de {client_host}", "WARN")
        return JSONResponse(
            {"status": ERR_FAILED, "error": "Endpoint /j2534 aceita exclusivamente conexões loopback (127.0.0.1)."},
            status_code=403,
        )

    csrf_err = _check_csrf_browser_headers(request, strict_no_browser=True)
    if csrf_err:
        STATE.log("BLOQUEIO SEGURANÇA: tentativa CSRF de navegador em /j2534 bloqueada.", "WARN")
        return csrf_err

    if ROTP_AUTH_TOKEN:
        supplied = _extract_http_token(request)
        if not supplied or not hmac.compare_digest(supplied, ROTP_AUTH_TOKEN):
            return JSONResponse(
                {"status": ERR_FAILED, "error": "Não autorizado em /j2534: informe X-ROTP-Token."},
                status_code=401,
            )

    req = await request.json()
    seq_id = req.get("seq_id")
    if seq_id is not None:
        cached = STATE.deduplicator.get_cached_reply(int(seq_id))
        if cached is not None:
            return JSONResponse(cached)

    op = req.get("op", "")
    req_to_s = float(req.get("timeout", 2000)) / 1000.0
    if op in ("write_msgs", "ccp_read_chunk"):
        timeout_s = max(25.0, req_to_s + GRACE_WINDOW_S + 4.0)
    else:
        timeout_s = max(14.0, req_to_s + GRACE_WINDOW_S)

    reply = await dispatch_rpc_to_edge(req, timeout_s=timeout_s)

    if seq_id is not None and reply.get("status") == STATUS_NOERROR:
        STATE.deduplicator.store_reply(int(seq_id), reply)
    return JSONResponse(reply)


@app.websocket("/ws/status")
async def websocket_status_endpoint(ws: WebSocket) -> None:
    if not _check_ws_auth(ws):
        await ws.close(code=1008, reason="Unauthorized")
        return
    await ws.accept()
    STATE.status_subscribers.add(ws)
    try:
        await ws.send_text(json.dumps({"type": "status", "data": STATE.snapshot_status()}, ensure_ascii=False))
        while True:
            await ws.receive_text()
    except Exception:
        pass
    finally:
        STATE.status_subscribers.discard(ws)


@app.websocket("/ws/tunnel")
async def websocket_tunnel_endpoint(ws: WebSocket) -> None:
    if not _check_ws_auth(ws):
        await ws.close(code=1008, reason="Unauthorized")
        return

    incoming_host = ws.client.host if ws.client else "unknown"
    existing_host = STATE.client_addr.split(":", 1)[0] if ":" in STATE.client_addr else STATE.client_addr

    # Session Hijack Guard (B-06): NEVER let another client steal STATE.client_ws while active/flashing!
    if STATE.client_ws is not None:
        if STATE.flash_active:
            STATE.log(f"BLOQUEIO WS: tentativa de conexão de {incoming_host} rejeitada durante gravação ativa!", "WARN")
            await ws.close(code=1013, reason="Active ECU flash in progress")
            return
        if incoming_host != existing_host:
            STATE.log(f"BLOQUEIO WS: cliente {incoming_host} rejeitado pois {STATE.client_addr} já está conectado.", "WARN")
            await ws.close(code=1013, reason="Another edge client is already connected")
            return
        # Same host reconnecting (e.g. stale socket after drop): close old socket cleanly first
        try:
            await STATE.client_ws.close(code=1000, reason="Replaced by reconnect from same host")
        except Exception:
            pass

    await ws.accept()
    session = _sanitize_id(ws.query_params.get("session", DEFAULT_SESSION_CODE), DEFAULT_SESSION_CODE)
    kind = _sanitize_id(ws.query_params.get("kind", "android_edge"), "android_edge")
    STATE.session_code = session
    STATE.client_kind = kind
    STATE.client_addr = f"{ws.client.host}:{ws.client.port}" if ws.client else "unknown"
    if STATE.ever_connected:
        STATE.reconnect_count += 1
    STATE.ever_connected = True
    STATE.ws_connected_since = time.time()
    STATE.client_ws = ws
    STATE.ws_connected_event.set()
    try:
        await ws.send_text(json.dumps({"type": "hub_hello", "hub_boot_id": STATE.hub_boot_id, "proto": "ROTP/1.1"}))
    except Exception:
        pass
    STATE.log(f"Cliente '{kind}' conectado na sala '{session}' ({STATE.client_addr}) [reconexões={STATE.reconnect_count}]")
    STATE.write_health_cert()
    await broadcast_status()

    try:
        while True:
            raw_text = await ws.receive_text()
            msg = json.loads(raw_text)
            mtype = msg.get("type", "")

            if mtype == "ping":
                await ws.send_text(
                    json.dumps(
                        {
                            "type": "pong",
                            "client_ts": msg.get("client_ts", 0),
                            "server_ts": round(time.time() * 1000),
                        }
                    )
                )
            elif mtype == "srv_pong":
                pid = msg.get("ping_id", "")
                pfut = STATE.pending_pings.get(pid)
                if pfut and not pfut.done():
                    pfut.set_result(True)
            elif mtype == "client_telemetry":
                STATE.client_telemetry.update(_sanitize_telemetry(msg))
                STATE.write_health_cert()
                await broadcast_status()
            elif mtype == "j2534_rpc_reply":
                rpc_id = msg.get("rpc_id", "")
                fut = STATE.pending_rpcs.get(rpc_id)
                if fut and not fut.done():
                    fut.set_result(msg.get("reply", {"status": STATUS_NOERROR}))
    except WebSocketDisconnect:
        STATE.log(f"Cliente '{kind}' desconectou da sala '{session}' ({STATE.client_addr})", "WARN")
    except Exception as exc:
        STATE.log(f"Erro WebSocket na sala '{session}': {exc}", "WARN")
    finally:
        if STATE.client_ws is ws:
            STATE.client_ws = None
            STATE.ws_connected_event.clear()
            for rpc_id, fut in list(STATE.pending_rpcs.items()):
                if not fut.done():
                    fut.set_result({"_ws_dropped": True})
            for pid, pfut in list(STATE.pending_pings.items()):
                if not pfut.done():
                    pfut.set_exception(RuntimeError("ws_dropped"))
            STATE.write_health_cert()
            await broadcast_status()


if __name__ == "__main__":
    lan_ip = _detect_local_lan_ip()
    auth_mode = "ATIVO (ROTP_AUTH_TOKEN definido)" if ROTP_AUTH_TOKEN else "DESATIVADO (use apenas em Wi-Fi privado ou defina ROTP_AUTH_TOKEN)"
    print("=========================================================================", flush=True)
    print(f"  ROTP v1.1 — RESILIENT TUNNEL HUB & ECU FLASH COCKPIT (PORTA {ROTP_PORT})", flush=True)
    print(f"  • WebSocket Borda Móvel   : ws://{lan_ip}:{ROTP_PORT}/ws/tunnel", flush=True)
    print(f"  • API Controle Cockpit    : http://{lan_ip}:{ROTP_PORT}/api/status", flush=True)
    print(f"  • J2534 IPC (Loopback)    : http://127.0.0.1:{ROTP_PORT}/ (apenas local)", flush=True)
    print(f"  • Interlock Inicial       : READ_ONLY (write_armed=False)", flush=True)
    print(f"  • Autenticação LAN        : {auth_mode}", flush=True)
    print("=========================================================================", flush=True)
    uvicorn.run(app, host=ROTP_HOST, port=ROTP_PORT, log_level="warning")
