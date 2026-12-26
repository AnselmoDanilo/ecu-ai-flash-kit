#!/usr/bin/env python3
"""
Deterministic Win32 Flash Controller & Binary Forensic Gate for Bosch ME(G)17.9.2 (TC1767).

Responsibilities:
  1. Forensic Pre-Flash Binary Gate:
     - Enforces exact 2.0 MB physical TC1767 PFLASH container (2,097,152 bytes).
     - Rejects 1.5 MB trimmed dumps for full PFLASH write.
     - Verifies SHA-256, 62/62 sum16 checksum blocks, signature tail integrity,
       and upper bank structural integrity (rejects artificial 0x00/0xFF padding).
     - Verifies expected ECU Software & Calibration identifiers inside the image.
  2. Hardware License Dongle & J2534 Driver Verification:
     - Checks Windows PnP for a connected USB license dongle (VID_0A89).
     - Checks 32-bit Windows PassThruSupport.04.04 registry for the ROTP J2534 driver.
  3. Safe Deterministic Win32 PCMflash Execution:
     - Zero blind coordinate clicking: locates real Win32 controls by class/text.
     - Verifies Interface (ROTP Phone Tunnel), ECU Module ([19]), and Verify&Fix CRC = ON.
     - Executes Identification, Read (Backup), Read/Clear DTC, and Write
       (ONLY with human_confirmed=True + matching SHA-256 + passing binary audit).
     - Streams structured progress events and captures timestamped window screenshots.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

try:
    import win32api  # noqa: F401
    import win32con  # noqa: F401
    import win32gui
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False

try:
    from PIL import ImageGrab
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

# =============================================================================
# Constants — Target ECU Container Format (ME(G)17.9.2 · TC1767)
# =============================================================================
PFLASH_BASE = 0x80000000
ROM_SIZE_2MB = 2097152
ROM_SIZE_1_5MB = 1572864
EXPECTED_CHECKSUMS_2MB = 62

EXPECTED_ECU_HW = os.environ.get("ROTP_ECU_HW", "17920002")
EXPECTED_ECU_MODEL = os.environ.get("ROTP_ECU_MODEL", "ME(G)17.9.2")
EXPECTED_ECU_SW = os.environ.get("ROTP_ECU_SW", "GHG-BB0DQSB0C000")
EXPECTED_ECU_CAL = os.environ.get("ROTP_ECU_CAL", "1792ECAA")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RELEASES_ROOT = PROJECT_ROOT / "releases"
LOGS_ROOT = PROJECT_ROOT / "logs" / "sessions"
BACKUPS_ROOT = Path(os.environ.get("ROTP_BACKUPS_DIR", str(PROJECT_ROOT / "backups")))
ASCII_STAGE_DIR = Path(os.environ.get("ROTP_STAGE_DIR", r"C:\ROTP_J2534\staging"))

# Win32 Common Control Messages
CB_GETCOUNT = 0x0146
CB_GETCURSEL = 0x0147
CB_GETLBTEXT = 0x0148
CB_GETLBTEXTLEN = 0x0149
CB_SETCURSEL = 0x014E
CBN_SELCHANGE = 1
BM_GETCHECK = 0x00F0
BM_SETCHECK = 0x00F1
BM_CLICK = 0x00F5
BST_CHECKED = 1
WM_SETTEXT = 0x000C
WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E
WM_COMMAND = 0x0111
PBM_GETRANGE = 0x0407
PBM_GETPOS = 0x0408
FILE_DLG_CMB13_ID = 0x047C
FILE_DLG_EDT1_ID = 0x0480


def _pcmflash_candidates() -> list[Path]:
    out: list[Path] = []
    env_exe = os.environ.get("PCMFLASH_EXE", "").strip()
    if env_exe:
        out.append(Path(env_exe))
    out.extend([
        Path(r"C:\Program Files (x86)\PCMflash\pcmflash.exe"),
        Path(r"C:\Program Files\PCMflash\pcmflash.exe"),
        Path(r"C:\PCMflash\pcmflash.exe"),
    ])
    return out


# =============================================================================
# 1. Forensic Binary & Checksum Verification (2.0 MB TC1767)
# =============================================================================
def calc_sum16(buf: bytes, start: int, end: int) -> tuple[int, int]:
    """TriCore 16-bit word sum & bitwise inverse over [start..end] inclusive."""
    count = (end - start + 1) // 2
    cs = sum(struct.unpack_from(f"<{count}H", buf, start)) & 0xFFFFFFFF
    return cs, (~cs) & 0xFFFFFFFF


def count_valid_checksum_blocks(buf: bytes) -> int:
    limit_addr = PFLASH_BASE + len(buf)
    valid = 0
    for off in range(0, len(buf) - 16, 4):
        s_addr, e_addr, c1, c2 = struct.unpack_from("<4I", buf, off)
        if (c1 ^ c2) == 0xFFFFFFFF and c1 not in (0, 0xFFFFFFFF, 0xCAFEAFFE):
            if (
                PFLASH_BASE <= s_addr < e_addr < limit_addr
                and (s_addr & 1) == 0
                and (e_addr & 1) == 1
                and (e_addr - s_addr) >= 0x30
            ):
                cs, ci = calc_sum16(buf, s_addr - PFLASH_BASE, e_addr - PFLASH_BASE)
                if cs == c1 and ci == c2:
                    valid += 1
    return valid


def audit_flash_binary(path: Path | str, profile: str | None = None) -> dict[str, Any]:
    """
    Forensic pre-flash binary audit.
    - profile='tc1767_me1792' (default): strict Bosch/Kefico ME(G)17.9.2 TC1767 2.0 MB / 62 sum16 gate.
    - profile='generic' (or ROTP_ECU_PROFILE=generic): size/entropy/SHA-256 gate for other ECUs
      where ECU-specific checksum and signature verification is handled by PCMflash.
    """
    active_profile = (profile or os.environ.get("ROTP_ECU_PROFILE", "tc1767_me1792")).strip().lower()
    p = Path(path)
    if not p.exists():
        return {"ok": False, "profile": active_profile, "error": f"Arquivo não encontrado: {p}", "errors": [f"Arquivo não encontrado: {p}"]}

    data = p.read_bytes()
    size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    errors: list[str] = []
    warnings: list[str] = []

    if active_profile == "generic":
        if size < 131072 or (size % 65536) != 0:
            errors.append(f"Tamanho inválido para imagem de ECU genérica: {size:,} bytes (mínimo 128 KB, múltiplo de 64 KB).")
        if size > 0 and (data.count(0x00) == size or data.count(0xFF) == size):
            errors.append("Imagem de flash vazia (100% 0x00 ou 0xFF). BLOQUEADO.")
        warnings.append(
            "Perfil 'generic' ativo: validação de checksum/assinatura específica da ECU delegada ao PCMflash (Verify&Fix CRC)."
        )
        return {
            "ok": len(errors) == 0,
            "profile": "generic",
            "path": str(p),
            "filename": p.name,
            "size_bytes": size,
            "sha256": sha256,
            "sha256_short": sha256[:16],
            "checksums_valid": None,
            "checksums_expected": None,
            "cal_rsa_present": None,
            "upper_tail_ok": None,
            "rsa_verification_note": "Generic profile: ECU-specific checksum and signature verification delegated to PCMflash.",
            "sw_match": None,
            "errors": errors,
            "warnings": warnings,
        }

    if size == ROM_SIZE_1_5MB:
        errors.append(
            "Arquivo de 1,5 MB (1.572.864 B) BLOQUEADO: TC1767 exige imagem física completa de 2,0 MB (2.097.152 B)."
        )
    elif size != ROM_SIZE_2MB:
        errors.append(f"Tamanho inválido: {size:,} bytes (esperado 2.097.152 bytes / 2,0 MB).")

    valid_cks = count_valid_checksum_blocks(data) if size >= ROM_SIZE_1_5MB else 0
    if size == ROM_SIZE_2MB and valid_cks != EXPECTED_CHECKSUMS_2MB:
        errors.append(f"Checksums inválidos: {valid_cks}/{EXPECTED_CHECKSUMS_2MB} blocos sum16 válidos.")

    # Verify structural integrity of signature regions & upper PFLASH bank
    cal_rsa_present = False
    upper_tail_ok = False
    if size == ROM_SIZE_2MB:
        cal_tail = data[0x07FE74:0x07FF00]
        cal_rsa_present = any(b not in (0x00, 0xFF) for b in cal_tail)
        upper_slice = data[0x180000:0x200000]
        c3_ratio = upper_slice.count(0xC3) / len(upper_slice)
        code_rsa = data[0x1FFE0C:0x1FFF04]
        code_rsa_present = any(b not in (0x00, 0xFF, 0xC3) for b in code_rsa)
        upper_tail_ok = c3_ratio > 0.50 and code_rsa_present
        if not cal_rsa_present:
            errors.append("Assinatura digital do setor de dados ausente ou zerada.")
        if not upper_tail_ok:
            errors.append(
                "Banco superior 0x180000..0x1FFFFF inválido (possível preenchimento artificial 0x00/0xFF). BLOQUEADO."
            )

    sw_found = EXPECTED_ECU_SW.encode("ascii") in data
    cal_found = EXPECTED_ECU_CAL.encode("ascii") in data
    if not sw_found or not cal_found:
        errors.append(
            f"Identificação SW/Cal incompatível na ROM (esperado {EXPECTED_ECU_SW} / {EXPECTED_ECU_CAL})."
        )

    return {
        "ok": len(errors) == 0,
        "profile": "tc1767_me1792",
        "path": str(p),
        "filename": p.name,
        "size_bytes": size,
        "sha256": sha256,
        "sha256_short": sha256[:16],
        "checksums_valid": valid_cks,
        "checksums_expected": EXPECTED_CHECKSUMS_2MB,
        "cal_rsa_present": cal_rsa_present,
        "upper_tail_ok": upper_tail_ok,
        "rsa_verification_note": "Structural non-empty check only; cryptographic RSA/CRC validation is performed by PCMflash Verify&Fix CRC.",
        "sw_match": sw_found and cal_found,
        "errors": errors,
        "warnings": warnings,
    }


def list_verified_binaries() -> list[dict[str, Any]]:
    """
    Dynamically discovers and audits 2.0 MB binary files in `releases/`
    and optional `ROTP_BIN_DIR` / `backups/` folders.
    """
    search_dirs: list[Path] = []
    if RELEASES_ROOT.exists():
        search_dirs.append(RELEASES_ROOT)
    extra_dir = os.environ.get("ROTP_BIN_DIR", "").strip()
    if extra_dir and Path(extra_dir).exists():
        search_dirs.append(Path(extra_dir))
    if BACKUPS_ROOT.exists():
        search_dirs.append(BACKUPS_ROOT)

    seen_paths: set[Path] = set()
    out: list[dict[str, Any]] = []
    for base in search_dirs:
        for bin_path in sorted(base.rglob("*.bin")):
            resolved = bin_path.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            audit = audit_flash_binary(resolved)
            bin_id = re.sub(r"[^a-zA-Z0-9_]+", "_", bin_path.stem).strip("_").lower()
            category = "Backup Local" if BACKUPS_ROOT.resolve() in resolved.parents else "Release Verificada"
            out.append({
                "id": bin_id,
                "label": f"{bin_path.name} ({category})",
                "description": (
                    f"{audit['size_bytes']:,} bytes · {audit['checksums_valid']}/{EXPECTED_CHECKSUMS_2MB} checksums · "
                    f"SW {EXPECTED_ECU_SW} / Cal {EXPECTED_ECU_CAL}"
                ),
                **audit,
            })
    return out


# =============================================================================
# 2. Hardware License Dongle & J2534 Driver Status
# =============================================================================
def check_license_dongle() -> dict[str, Any]:
    """Verifies physical USB license dongle (VID_0A89) presence on Windows."""
    try:
        ps_cmd = (
            "Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | "
            "Where-Object { $_.InstanceId -like 'USB\\VID_0A89*' -or "
            "($_.Class -eq 'GuardantDongles' -and $_.InstanceId -like 'USB\\*') } | "
            "Select-Object Status, Class, FriendlyName | ConvertTo-Json -Compress"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
        )
        raw = res.stdout.strip()
        if not raw:
            return {"present": False, "devices": [], "hint": "Conecte o dongle USB de licença do PCMflash no PC."}
        parsed = json.loads(raw)
        devs = parsed if isinstance(parsed, list) else [parsed]
        ok_devs = [d for d in devs if str(d.get("Status", "")).upper() == "OK"]
        return {"present": len(ok_devs) > 0, "devices": devs}
    except Exception as exc:
        return {"present": False, "devices": [], "error": str(exc)}


def find_pcmflash_exe() -> Path | None:
    for p in _pcmflash_candidates():
        if p.exists():
            return p
    return None


def check_rotp_j2534_registered() -> dict[str, Any]:
    """Checks 32-bit Windows PassThruSupport.04.04 registry entries."""
    try:
        ps_cmd = (
            "Get-ChildItem 'HKLM:\\SOFTWARE\\WOW6432Node\\PassThruSupport.04.04' -ErrorAction SilentlyContinue | "
            "ForEach-Object { $p = Get-ItemProperty $_.PSPath; "
            "[PSCustomObject]@{Key=$_.PSChildName; Name=$p.Name; Dll=$p.FunctionLibrary} } | ConvertTo-Json -Compress"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=5,
        )
        raw = res.stdout.strip()
        if not raw:
            return {"rotp_registered": False, "drivers": []}
        parsed = json.loads(raw)
        drivers = parsed if isinstance(parsed, list) else [parsed]
        rotp = [d for d in drivers if "ROTP" in str(d.get("Name", "")) or "ROTP" in str(d.get("Key", ""))]
        return {"rotp_registered": len(rotp) > 0, "rotp_driver": rotp[0] if rotp else None, "drivers": drivers}
    except Exception as exc:
        return {"rotp_registered": False, "drivers": [], "error": str(exc)}


# =============================================================================
# 3. Deterministic Win32 PCMflash Controller
# =============================================================================
def _get_window_text(hwnd: int) -> str:
    length = win32gui.SendMessage(hwnd, WM_GETTEXTLENGTH, 0, 0)
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 2)
    ctypes.windll.user32.SendMessageW(hwnd, WM_GETTEXT, length + 1, buf)
    return buf.value


def _set_window_text(hwnd: int, text: str) -> None:
    buf = ctypes.create_unicode_buffer(text)
    ctypes.windll.user32.SendMessageW(hwnd, WM_SETTEXT, 0, buf)


def _get_combo_items(hwnd: int) -> list[str]:
    count = win32gui.SendMessage(hwnd, CB_GETCOUNT, 0, 0)
    items: list[str] = []
    for i in range(max(0, count)):
        n = win32gui.SendMessage(hwnd, CB_GETLBTEXTLEN, i, 0)
        if n >= 0:
            buf = ctypes.create_unicode_buffer(n + 2)
            ctypes.windll.user32.SendMessageW(hwnd, CB_GETLBTEXT, i, buf)
            items.append(buf.value)
        else:
            items.append("")
    return items


def _select_combo_item(parent_hwnd: int, combo_hwnd: int, idx: int) -> None:
    ctrl_id = win32gui.GetDlgCtrlID(combo_hwnd)
    win32gui.SendMessage(combo_hwnd, CB_SETCURSEL, idx, 0)
    win32gui.SendMessage(parent_hwnd, WM_COMMAND, (CBN_SELCHANGE << 16) | (ctrl_id & 0xFFFF), combo_hwnd)


PCMFLASH_MODAL_ABORT_KEYWORDS = (
    "error", "fail", "not responding", "incorrect", "not supported",
    "cannot", "unable", "corrupt", "invalid", "mismatch", "unusual",
    "low voltage", "voltage is low", "voltage too low", "battery low",
    "wrong file", "different ecu", "different module", "unsupported", "unknown",
)

PCMFLASH_MODAL_ALLOWLIST = (
    "switch ignition on",
    "turn ignition on",
    "correct checksums",
    "checksums will be corrected",
    "start reading",
    "start writing",
    "do you want to write",
    "clear dtc",
    "clear fault codes",
)


def _get_window_pid(hwnd: int) -> int:
    """Returns the Win32 Process ID owning hwnd (0 on error)."""
    try:
        pid = ctypes.c_ulong(0)
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return int(pid.value)
    except Exception:
        return 0


def _find_file_dialog_edit(dlg_hwnd: int) -> int | None:
    """
    Locates the authentic File Name Edit control inside a Win32 #32770 Open/Save dialog
    using standard Common Dialog IDs (cmb13=0x047C -> child Edit, or edt1=0x0480),
    avoiding the Windows 10/11 search box Edit control (F-09).
    """
    try:
        for ctrl_id in (FILE_DLG_CMB13_ID, FILE_DLG_EDT1_ID):
            h_ctrl = ctypes.windll.user32.GetDlgItem(dlg_hwnd, ctrl_id)
            if not h_ctrl:
                continue
            cls = win32gui.GetClassName(h_ctrl)
            if cls == "Edit":
                return int(h_ctrl)
            found_edit: list[int] = []

            def _descend(c: int, _: Any) -> None:
                try:
                    if not found_edit and win32gui.GetClassName(c) == "Edit":
                        found_edit.append(c)
                except Exception:
                    pass

            win32gui.EnumChildWindows(h_ctrl, _descend, None)
            if found_edit:
                return found_edit[0]
    except Exception:
        pass
    return None


def select_abort_dialog_button(buttons: dict[str, int]) -> int | None:
    """
    Safely picks the cancel/dismiss button on an aborted Win32 modal (NB-06):
    - Supports English & pt-BR ('No', 'Não', 'Cancel', 'Cancelar', 'Abort', 'Abortar', 'Close', 'Fechar')
    - NEVER clicks 'OK' on multi-button dialogs (e.g. MB_OKCANCEL); only clicks 'OK' if it is the sole button (MB_OK).
    """
    for label in ("No", "Não", "Cancel", "Cancelar", "Abort", "Abortar", "Close", "Fechar"):
        if label in buttons:
            return buttons[label]
    if len(buttons) == 1 and "OK" in buttons:
        return buttons["OK"]
    return None


def classify_pcmflash_modal(text: str) -> str:
    """
    Classifies a PCMflash Win32 modal dialog strictly (F-08):
      - 'completed': operation succeeded
      - 'abort': fatal/error/unusual/low-voltage condition -> must cancel and abort
      - 'confirm': exact allowlisted expected prompt (even if accompanied by standard
                   precautionary text like 'Warning! Make sure battery voltage is stable') -> safe to confirm
      - 'unknown': unrecognized prompt -> NEVER auto-click
    """
    low = (text or "").lower()
    if "completed successfully" in low:
        return "completed"
    if any(k in low for k in PCMFLASH_MODAL_ABORT_KEYWORDS):
        return "abort"
    if any(p in low for p in PCMFLASH_MODAL_ALLOWLIST):
        return "confirm"
    return "unknown"


def _click_dialog_button(parent_hwnd: int, btn_hwnd: int) -> bool:
    """Reliably triggers a Win32 #32770 dialog button without requiring foreground focus.

    Safely handles transient dialogs (e.g., auto-closing update popups) that may be
    destroyed between enumeration and PostMessage (Win32 error 1400).
    """
    try:
        if not (win32gui.IsWindow(parent_hwnd) and win32gui.IsWindow(btn_hwnd)):
            return False
        ctrl_id = win32gui.GetDlgCtrlID(btn_hwnd)
        if not win32gui.IsWindow(parent_hwnd):
            return False
        win32gui.PostMessage(parent_hwnd, WM_COMMAND, ctrl_id & 0xFFFF, btn_hwnd)
        return True
    except Exception:
        return False


def _parse_pcmflash_log(log_text: str) -> dict[str, Any]:
    info: dict[str, Any] = {}
    patterns = {
        "hardware": r"Hardware:\s*([^\r\n]+)",
        "ecu": r"ECU:\s*([^\r\n]+)",
        "sw_version": r"SW Version:\s*([^\r\n]+)",
        "calibration": r"Calibration:\s*([^\r\n]+)",
        "cvn": r"CVN:\s*([^\r\n]+)",
        "protocol": r"Protocol:\s*([^\r\n]+)",
        "interface": r"Interface:\s*([^\r\n]+)",
        "firmware": r"Firmware:\s*([^\r\n]+)",
    }
    for k, pat in patterns.items():
        matches = re.findall(pat, log_text)
        if matches:
            info[k] = matches[-1].strip()
    lines = [ln.strip() for ln in log_text.splitlines() if ln.strip()]
    info["last_line"] = lines[-1] if lines else ""
    info["lines_tail"] = lines[-10:]
    return info


def _detect_phase_from_log(log_text: str) -> tuple[str, int | None]:
    low = log_text.lower()
    if "completed successfully" in low:
        return "Concluído com sucesso!", 100
    if "completed with error" in low or "error:" in low or "failed" in low:
        return "Erro reportado pelo PCMflash", None
    if "completion" in low:
        return "Finalizando gravação (Completion)", 96
    if "validation" in low:
        return "Validando assinatura/CRC (Validation)", 92
    if "verification" in low:
        return "Verificando Flash (Verification)", 85
    if "transfering area" in low or "transfering data" in low:
        return "Transferindo imagem para a ECU...", None
    if "erasing area" in low:
        return "Apagando setor da Flash (Erasing area 1)...", 12
    if "reading" in low:
        return "Lendo memória da ECU...", None
    if "identification" in low:
        return "Identificando ECU...", 40
    return "Executando operação no PCMflash...", None


def compare_read_with_reference(read_path: Path | str, ref_path: Path | str | None = None) -> dict[str, Any]:
    """Compares a live 2.0 MB PCMflash Read bit-by-bit against an optional local backup reference."""
    rp = Path(read_path)
    audit = audit_flash_binary(rp)
    ref_env = os.environ.get("ROTP_ORI_BACKUP_PATH", "").strip()
    ref_p = Path(ref_path) if ref_path else (Path(ref_env) if ref_env else None)
    if not ref_p or not ref_p.exists() or not rp.exists():
        return {"ok": audit["ok"], "audit": audit, "compared_to_reference": False}
    rb = rp.read_bytes()
    ob = ref_p.read_bytes()
    if len(rb) != len(ob):
        return {"ok": False, "audit": audit, "compared_to_reference": True, "is_exact_match": False, "size_diff": len(rb) - len(ob)}
    diffs = [i for i in range(len(rb)) if rb[i] != ob[i]]
    return {
        "ok": True,
        "audit": audit,
        "compared_to_reference": True,
        "is_exact_match": len(diffs) == 0,
        "total_diff_bytes": len(diffs),
        "read_sha256": audit["sha256"],
        "reference_sha256": hashlib.sha256(ob).hexdigest(),
    }


class PcmFlashController:
    """Deterministic Win32 controller for PCMflash with live status callbacks."""

    def __init__(self, progress_cb: Callable[[str, int, str, dict[str, Any]], None] | None = None):
        self.progress_cb = progress_cb or (lambda phase, pct, msg, extra: None)
        self.session_dir = LOGS_ROOT / datetime.now().strftime("%Y%m%d_%H%M%S")
        self.session_dir.mkdir(parents=True, exist_ok=True)

    def _emit(self, phase: str, pct: int, msg: str, extra: dict[str, Any] | None = None) -> None:
        self.progress_cb(phase, pct, msg, extra or {})

    def find_main_window(self) -> int | None:
        if not HAS_WIN32:
            return None
        found: list[int] = []

        def _enum(hwnd: int, _: Any) -> None:
            if not win32gui.IsWindowVisible(hwnd):
                return
            title = win32gui.GetWindowText(hwnd)
            if title.startswith("PCMflash ["):
                found.append(hwnd)

        win32gui.EnumWindows(_enum, None)
        return found[0] if found else None

    def find_modal_popups(self, main_hwnd: int | None = None, owner_pid: int = 0) -> list[dict[str, Any]]:
        """Finds visible dialogs owned strictly by the PCMflash Process ID (NB-06)."""
        if not HAS_WIN32:
            return []
        resolved_pid = owner_pid or (_get_window_pid(main_hwnd) if main_hwnd else 0)
        if not resolved_pid:
            existing = self.find_main_window()
            if existing:
                resolved_pid = _get_window_pid(existing)
        popups: list[dict[str, Any]] = []

        def _enum(hwnd: int, _: Any) -> None:
            try:
                if not win32gui.IsWindowVisible(hwnd):
                    return
                if main_hwnd and hwnd == main_hwnd:
                    return
                if resolved_pid and _get_window_pid(hwnd) != resolved_pid:
                    return
                title = win32gui.GetWindowText(hwnd)
                cls = win32gui.GetClassName(hwnd)
                if title in ("PCMflash", "Download") or (cls == "#32770" and "PCMflash" in title):
                    texts: list[str] = []
                    buttons: dict[str, int] = {}

                    def _child(ch: int, __: Any) -> None:
                        try:
                            ccls = win32gui.GetClassName(ch)
                            txt = _get_window_text(ch).strip()
                            if ccls == "Button" and txt:
                                buttons[txt.replace("&", "")] = ch
                            elif txt:
                                texts.append(txt)
                        except Exception:
                            pass

                    win32gui.EnumChildWindows(hwnd, _child, None)
                    popups.append({
                        "hwnd": hwnd,
                        "title": title,
                        "text": " | ".join(texts),
                        "buttons": buttons,
                    })
            except Exception:
                pass

        try:
            win32gui.EnumWindows(_enum, None)
        except Exception:
            pass
        return popups

    def capture_screenshot(self, hwnd: int, tag: str) -> str | None:
        if not (HAS_WIN32 and HAS_PIL and hwnd):
            return None
        try:
            rect = win32gui.GetWindowRect(hwnd)
            if rect[2] > rect[0] and rect[3] > rect[1]:
                img = ImageGrab.grab(bbox=rect)
                out = self.session_dir / f"{tag}_{int(time.time())}.png"
                img.save(out)
                return str(out)
        except Exception:
            return None
        return None

    def ensure_launched(self) -> int:
        if not HAS_WIN32:
            raise RuntimeError("pywin32 (win32gui) não disponível neste ambiente.")
        hwnd = self.find_main_window()
        if hwnd:
            return hwnd

        exe = find_pcmflash_exe()
        if not exe:
            raise RuntimeError(
                "pcmflash.exe não encontrado. Defina a variável de ambiente PCMFLASH_EXE "
                "ou instale em C:\\Program Files (x86)\\PCMflash\\pcmflash.exe."
            )

        subprocess.run(["taskkill", "/F", "/IM", "pcmflash.exe"], capture_output=True)
        time.sleep(0.4)

        self._emit("launching", 5, f"Abrindo PCMflash ({exe.name})...", {})
        proc = subprocess.Popen(
            [str(exe)],
            cwd=str(exe.parent),
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        deadline = time.time() + 30.0
        while time.time() < deadline:
            for pop in self.find_modal_popups(owner_pid=proc.pid):
                low = pop["text"].lower()
                if (
                    pop["title"].lower() == "download"
                    or "update" in low
                    or "new version" in low
                    or "atualiza" in low
                ):
                    btn = select_abort_dialog_button(pop["buttons"])
                    if btn:
                        _click_dialog_button(pop["hwnd"], btn)
                        time.sleep(0.3)
            hwnd = self.find_main_window()
            if hwnd:
                time.sleep(0.6)
                return hwnd
            time.sleep(0.4)
        raise RuntimeError("Timeout aguardando janela principal do PCMflash. Verifique o dongle USB de licença.")

    def inspect_controls(self, main_hwnd: int) -> dict[str, Any]:
        """Maps real Win32 controls inside PCMflash."""
        combos: list[tuple[int, int, str, list[str]]] = []
        edits: list[tuple[int, int, int, str]] = []
        buttons: dict[str, int] = {}
        progress_hwnd: int | None = None

        def _child(ch: int, _: Any) -> None:
            nonlocal progress_hwnd
            cls = win32gui.GetClassName(ch)
            rect = win32gui.GetWindowRect(ch)
            txt = _get_window_text(ch)
            if cls == "ComboBox":
                combos.append((rect[1], ch, txt, _get_combo_items(ch)))
            elif cls == "Edit":
                height = rect[3] - rect[1]
                edits.append((height, rect[1], ch, txt))
            elif cls == "Button":
                clean = txt.strip()
                if clean:
                    buttons[clean] = ch
            elif cls.lower() == "msctls_progress32":
                progress_hwnd = ch

        win32gui.EnumChildWindows(main_hwnd, _child, None)
        combos.sort(key=lambda x: x[0])
        edits.sort(key=lambda x: x[0])

        iface_combo = combos[0] if len(combos) >= 1 else None
        ecu_combo = combos[1] if len(combos) >= 2 else None
        file_edit = edits[0] if len(edits) >= 1 else None
        log_edit = edits[-1] if len(edits) >= 2 else (edits[0] if edits else None)

        crc_hwnd = buttons.get("Verify&&Fix CRC") or buttons.get("Verify&Fix CRC")
        crc_checked = bool(win32gui.SendMessage(crc_hwnd, BM_GETCHECK, 0, 0) == BST_CHECKED) if crc_hwnd else None

        prog_pct = 0
        if progress_hwnd:
            try:
                pos = win32gui.SendMessage(progress_hwnd, PBM_GETPOS, 0, 0)
                hi = win32gui.SendMessage(progress_hwnd, PBM_GETRANGE, 0, 0)
                if hi and hi > 0:
                    prog_pct = max(0, min(100, int(round((pos * 100.0) / hi))))
            except Exception:
                prog_pct = 0

        return {
            "main_hwnd": main_hwnd,
            "title": win32gui.GetWindowText(main_hwnd),
            "interface_hwnd": iface_combo[1] if iface_combo else None,
            "interface_text": iface_combo[2] if iface_combo else "",
            "interface_items": iface_combo[3] if iface_combo else [],
            "ecu_hwnd": ecu_combo[1] if ecu_combo else None,
            "ecu_text": ecu_combo[2] if ecu_combo else "",
            "ecu_items": ecu_combo[3] if ecu_combo else [],
            "file_hwnd": file_edit[2] if file_edit else None,
            "file_text": file_edit[3] if file_edit else "",
            "log_hwnd": log_edit[2] if log_edit else None,
            "log_text": log_edit[3] if log_edit else "",
            "buttons": buttons,
            "crc_hwnd": crc_hwnd,
            "crc_checked": crc_checked,
            "progress_hwnd": progress_hwnd,
            "progress_pct": prog_pct,
        }

    def prepare_me1792_session(self, preferred_interface: str = "ROTP") -> dict[str, Any]:
        """Configures HKCU\\Software\\PCMflash for Module [19], launches PCMflash, and verifies Interface + Verify&Fix CRC."""
        dongle = check_license_dongle()
        if not dongle.get("present"):
            raise RuntimeError("Dongle USB físico de licença do PCMflash NÃO detectado no PC Windows.")

        target_ecu = os.environ.get(
            "ROTP_PCMFLASH_MODULE",
            "Kia/Hyundai: 1.6L, 2.0L, 3.0L (ME17.9.2/ME(D)(G)17.9.8)",
        )
        target_adapter = "J2534: Tactrix OpenPort 2.0 (ROTP Phone Tunnel)"
        try:
            import winreg
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\PCMflash") as k:
                cur_ecu = ""
                try:
                    cur_ecu = winreg.QueryValueEx(k, "ECU")[0]
                except Exception:
                    pass
                winreg.SetValueEx(k, "ECU", 0, winreg.REG_SZ, target_ecu)
                if "rotp" in preferred_interface.lower():
                    winreg.SetValueEx(k, "Adapter", 0, winreg.REG_SZ, target_adapter)
                winreg.SetValueEx(k, "Logging", 0, winreg.REG_DWORD, 1)
                if cur_ecu != target_ecu and self.find_main_window():
                    subprocess.run(["taskkill", "/F", "/IM", "pcmflash.exe"], capture_output=True)
                    time.sleep(0.5)
        except Exception:
            pass

        hwnd = self.ensure_launched()
        try:
            win32gui.SetForegroundWindow(hwnd)
        except Exception:
            pass
        ctrl = self.inspect_controls(hwnd)

        if not ctrl["interface_hwnd"]:
            raise RuntimeError("ComboBox de Interface J2534 não encontrado no PCMflash.")
        iface_idx = -1
        for i, item in enumerate(ctrl["interface_items"]):
            if preferred_interface.lower() in item.lower():
                iface_idx = i
                break
        if iface_idx < 0:
            raise RuntimeError(
                f"Interface '{preferred_interface}' não encontrada no PCMflash. Disponíveis: {ctrl['interface_items']}. "
                "Execute drivers\\rotp_j2534_dll\\install_rotp_admin.bat para registrar ROTPPhoneJ2534.dll."
            )
        _select_combo_item(hwnd, ctrl["interface_hwnd"], iface_idx)
        time.sleep(0.3)

        if ctrl["crc_hwnd"]:
            checked = win32gui.SendMessage(ctrl["crc_hwnd"], BM_GETCHECK, 0, 0) == BST_CHECKED
            if not checked:
                # F-09: Use BM_CLICK (not BM_SETCHECK) so PCMflash receives BN_CLICKED and updates its internal flag
                win32gui.SendMessage(ctrl["crc_hwnd"], BM_CLICK, 0, 0)
                time.sleep(0.2)

        verified = self.inspect_controls(hwnd)
        if preferred_interface.lower() not in verified["interface_text"].lower():
            raise RuntimeError(f"Falha ao confirmar interface selecionada: '{verified['interface_text']}'")
        if verified["crc_checked"] is False:
            raise RuntimeError("Checkbox 'Verify&Fix CRC' não ficou marcado — abortado por segurança.")

        self.capture_screenshot(hwnd, "prepared")
        return verified

    def _handle_open_file_dialog(self, target_path: Path, owner_hwnd: int | None = None) -> bool:
        opened = False
        owner_pid = _get_window_pid(owner_hwnd) if owner_hwnd else 0

        def _enum(h: int, _: Any) -> None:
            nonlocal opened
            try:
                if opened or not win32gui.IsWindowVisible(h):
                    return
                if owner_pid and _get_window_pid(h) != owner_pid:
                    return
                cls = win32gui.GetClassName(h)
                title = win32gui.GetWindowText(h).lower()
                if cls == "#32770" and any(k in title for k in ("open", "abrir", "select", "selecionar")):
                    edit_h = _find_file_dialog_edit(h)
                    open_btn = None

                    def _ch(c: int, __: Any) -> None:
                        nonlocal edit_h, open_btn
                        try:
                            ccls = win32gui.GetClassName(c)
                            ct = _get_window_text(c).replace("&", "").strip().lower()
                            if ccls == "Button" and ct in ("open", "abrir", "ok"):
                                open_btn = c
                        except Exception:
                            pass

                    win32gui.EnumChildWindows(h, _ch, None)
                    if edit_h and open_btn:
                        _set_window_text(edit_h, str(target_path.resolve()))
                        time.sleep(0.25)
                        _click_dialog_button(h, open_btn)
                        opened = True
            except Exception:
                pass

        try:
            win32gui.EnumWindows(_enum, None)
        except Exception:
            pass
        return opened

    def _handle_save_as_dialog(self, target_path: Path, owner_hwnd: int | None = None) -> bool:
        saved = False
        owner_pid = _get_window_pid(owner_hwnd) if owner_hwnd else 0

        def _enum(h: int, _: Any) -> None:
            nonlocal saved
            try:
                if saved or not win32gui.IsWindowVisible(h):
                    return
                if owner_pid and _get_window_pid(h) != owner_pid:
                    return
                cls = win32gui.GetClassName(h)
                title = win32gui.GetWindowText(h).lower()
                if cls == "#32770" and any(k in title for k in ("save", "salvar")):
                    edit_h = _find_file_dialog_edit(h)
                    save_btn = None

                    def _ch(c: int, __: Any) -> None:
                        nonlocal edit_h, save_btn
                        try:
                            ccls = win32gui.GetClassName(c)
                            ct = _get_window_text(c).replace("&", "").strip().lower()
                            if ccls == "Button" and ct in ("save", "salvar"):
                                save_btn = c
                        except Exception:
                            pass

                    win32gui.EnumChildWindows(h, _ch, None)
                    if edit_h and save_btn:
                        _set_window_text(edit_h, str(target_path.resolve()))
                        time.sleep(0.25)
                        _click_dialog_button(h, save_btn)
                        saved = True
            except Exception:
                pass

        try:
            win32gui.EnumWindows(_enum, None)
        except Exception:
            pass
        return saved

    def _wait_operation_completion(
        self,
        hwnd: int,
        baseline_log_len: int,
        timeout_sec: float,
        op_label: str,
        auto_confirm_start: bool = False,
        save_target: Path | None = None,
    ) -> dict[str, Any]:
        start = time.time()
        last_phase = ""
        last_pct = -1
        popup_messages: list[str] = []
        completed_ok = False

        while (time.time() - start) < timeout_sec:
            ctrl = self.inspect_controls(hwnd)
            full_log = ctrl["log_text"]
            delta_log = full_log[baseline_log_len:] if len(full_log) >= baseline_log_len else full_log
            phase, inferred_pct = _detect_phase_from_log(delta_log)
            pct = ctrl["progress_pct"] if ctrl["progress_pct"] > 0 else (inferred_pct or max(0, last_pct))
            parsed = _parse_pcmflash_log(delta_log)

            if phase != last_phase or abs(pct - last_pct) >= 2:
                last_phase = phase
                last_pct = pct
                self._emit(
                    op_label,
                    pct,
                    f"{phase} | {parsed.get('last_line', '')}",
                    {"ecu_info": parsed, "pcm_progress": pct},
                )

            if save_target is not None:
                if self._handle_save_as_dialog(save_target, owner_hwnd=hwnd):
                    self._emit(op_label, 98, f"Salvando backup em {save_target.name}...", {})
                    time.sleep(0.8)

            for pop in self.find_modal_popups(hwnd):
                ptxt = pop["text"]
                low = ptxt.lower()
                m_pct = re.search(r"\[(\d{1,3})%\]", ptxt)
                if m_pct:
                    child_pct = max(0, min(99, int(m_pct.group(1))))
                    if abs(child_pct - last_pct) >= 1:
                        last_pct = child_pct
                        head_line = ptxt.split("|")[0].strip()
                        self._emit(op_label, child_pct, head_line, {"pcm_progress": child_pct})
                if ptxt and ptxt not in popup_messages and not m_pct:
                    popup_messages.append(ptxt)
                modal_kind = classify_pcmflash_modal(ptxt)
                if modal_kind == "completed":
                    completed_ok = True
                    self.capture_screenshot(hwnd, f"{op_label}_completed")
                    ok_btn = pop["buttons"].get("OK")
                    if ok_btn:
                        _click_dialog_button(pop["hwnd"], ok_btn)
                    time.sleep(0.4)
                    for pop2 in self.find_modal_popups(hwnd):
                        b2 = pop2["buttons"].get("OK") or pop2["buttons"].get("Close")
                        if b2:
                            _click_dialog_button(pop2["hwnd"], b2)
                    return {
                        "ok": True,
                        "log_delta": delta_log,
                        "ecu_info": _parse_pcmflash_log(full_log),
                        "popups": popup_messages,
                        "ignition_off_required": "ignition" in low,
                    }
                if modal_kind == "abort":
                    self.capture_screenshot(hwnd, f"{op_label}_error")
                    cancel_btn = select_abort_dialog_button(pop["buttons"])
                    if cancel_btn:
                        _click_dialog_button(pop["hwnd"], cancel_btn)
                    return {
                        "ok": False,
                        "error": f"Modal bloqueado por segurança: {ptxt}",
                        "log_delta": delta_log,
                        "ecu_info": _parse_pcmflash_log(full_log),
                        "popups": popup_messages,
                    }
                if auto_confirm_start and modal_kind == "confirm":
                    self.capture_screenshot(hwnd, f"{op_label}_confirm")
                    yes_btn = pop["buttons"].get("Yes") or pop["buttons"].get("Sim") or pop["buttons"].get("OK")
                    if yes_btn:
                        self._emit(op_label, max(last_pct, 12), f"Confirmando modal esperado PCMflash: {ptxt[:120]}", {})
                        _click_dialog_button(pop["hwnd"], yes_btn)
                        time.sleep(0.4)
                        continue

            if "completed successfully" in delta_log.lower() or (
                op_label == "identify" and "completed" in delta_log.lower() and "sw version:" in delta_log.lower()
            ):
                completed_ok = True
                self.capture_screenshot(hwnd, f"{op_label}_ok")
                return {
                    "ok": True,
                    "log_delta": delta_log,
                    "ecu_info": _parse_pcmflash_log(full_log),
                    "popups": popup_messages,
                    "ignition_off_required": False,
                }
            if "completed with error" in delta_log.lower():
                self.capture_screenshot(hwnd, f"{op_label}_err")
                return {
                    "ok": False,
                    "error": parsed.get("last_line") or "PCMflash reportou Completed with error",
                    "log_delta": delta_log,
                    "ecu_info": _parse_pcmflash_log(full_log),
                    "popups": popup_messages,
                }

            time.sleep(0.5)

        self.capture_screenshot(hwnd, f"{op_label}_timeout")
        return {
            "ok": completed_ok,
            "error": f"Timeout ({int(timeout_sec)}s) aguardando conclusão de {op_label}.",
            "popups": popup_messages,
        }

    def run_identify(self, preferred_interface: str = "ROTP") -> dict[str, Any]:
        self._emit("identify", 10, "Preparando PCMflash Módulo [19] para Identificação...", {})
        ctrl = self.prepare_me1792_session(preferred_interface)
        btn = ctrl["buttons"].get("Identification")
        if not btn:
            raise RuntimeError("Botão 'Identification' não encontrado no PCMflash.")
        base_len = len(ctrl["log_text"])
        self._emit("identify", 30, "Enviando Identification (0x1A) via túnel...", {})
        _click_dialog_button(ctrl["main_hwnd"], btn)
        res = self._wait_operation_completion(ctrl["main_hwnd"], base_len, timeout_sec=35.0, op_label="identify")
        ecu = res.get("ecu_info", {})
        res["ecu_match"] = (
            ecu.get("sw_version") == EXPECTED_ECU_SW and ecu.get("calibration") == EXPECTED_ECU_CAL
        )
        return res

    def run_read_dtc(self, preferred_interface: str = "ROTP") -> dict[str, Any]:
        self._emit("read_dtc", 15, "Lendo códigos de falha (DTC) via PCMflash...", {})
        ctrl = self.prepare_me1792_session(preferred_interface)
        btn = ctrl["buttons"].get("Read DTC")
        if not btn:
            raise RuntimeError("Botão 'Read DTC' não encontrado no PCMflash.")
        base_len = len(ctrl["log_text"])
        _click_dialog_button(ctrl["main_hwnd"], btn)
        return self._wait_operation_completion(ctrl["main_hwnd"], base_len, timeout_sec=30.0, op_label="read_dtc")

    def run_clear_dtc(self, preferred_interface: str = "ROTP") -> dict[str, Any]:
        self._emit("clear_dtc", 15, "Limpando DTCs via PCMflash...", {})
        ctrl = self.prepare_me1792_session(preferred_interface)
        btn = ctrl["buttons"].get("Clear DTC")
        if not btn:
            raise RuntimeError("Botão 'Clear DTC' não encontrado no PCMflash.")
        base_len = len(ctrl["log_text"])
        _click_dialog_button(ctrl["main_hwnd"], btn)
        return self._wait_operation_completion(
            ctrl["main_hwnd"], base_len, timeout_sec=30.0, op_label="clear_dtc", auto_confirm_start=True
        )

    def run_read_backup(self, preferred_interface: str = "ROTP") -> dict[str, Any]:
        self._emit("read_backup", 5, "Preparando leitura completa (Read 2.0 MB) via Turbo CCP...", {})
        ctrl = self.prepare_me1792_session(preferred_interface)
        btn = ctrl["buttons"].get("Read")
        if not btn:
            raise RuntimeError("Botão 'Read' não encontrado no PCMflash.")
        base_len = len(ctrl["log_text"])
        BACKUPS_ROOT.mkdir(parents=True, exist_ok=True)
        out_path = BACKUPS_ROOT / f"ECU_LIVE_READ_{datetime.now().strftime('%Y%m%d_%H%M%S')}.bin"
        _click_dialog_button(ctrl["main_hwnd"], btn)
        res = self._wait_operation_completion(
            ctrl["main_hwnd"],
            base_len,
            timeout_sec=1800.0,
            op_label="read_backup",
            auto_confirm_start=True,
            save_target=out_path,
        )
        if res.get("ok") and out_path.exists():
            res["saved_path"] = str(out_path)
            res["comparison"] = compare_read_with_reference(out_path)
        return res

    def run_write_map(
        self,
        bin_path: Path | str,
        expected_sha256: str,
        human_confirmed: bool,
        preferred_interface: str = "ROTP",
    ) -> dict[str, Any]:
        """Executes ECU Write ONLY after passing every forensic & human confirmation gate."""
        if not human_confirmed:
            raise RuntimeError("BLOQUEADO: Escrita exige confirmação humana explícita.")

        audit = audit_flash_binary(bin_path)
        if not audit["ok"]:
            raise RuntimeError(f"BLOQUEADO na auditoria do binário: {'; '.join(audit['errors'])}")
        if expected_sha256 and audit["sha256"].lower() != expected_sha256.lower():
            raise RuntimeError(
                f"BLOQUEADO: SHA-256 divergiu! Esperado {expected_sha256[:16]}, arquivo tem {audit['sha256'][:16]}."
            )

        self._emit("write_prepare", 5, f"Binário 2.0 MB auditado (62/62 cks, SHA {audit['sha256_short']}). Preparando PCMflash...", {"audit": audit})
        ctrl = self.prepare_me1792_session(preferred_interface)
        if not ctrl["file_hwnd"]:
            raise RuntimeError("Campo de caminho do arquivo não encontrado no PCMflash.")
        btn_write = ctrl["buttons"].get("Write")
        if not btn_write:
            raise RuntimeError("Botão 'Write' não encontrado no PCMflash.")

        # Ensure clean ASCII staging path for 32-bit Windows file picker
        resolved_bin = Path(bin_path).resolve()
        try:
            str(resolved_bin).encode("ascii")
            load_path = resolved_bin
        except UnicodeEncodeError:
            ASCII_STAGE_DIR.mkdir(parents=True, exist_ok=True)
            load_path = ASCII_STAGE_DIR / resolved_bin.name
            shutil.copy2(resolved_bin, load_path)
            if hashlib.sha256(load_path.read_bytes()).hexdigest().lower() != audit["sha256"].lower():
                raise RuntimeError("Falha de integridade SHA-256 na cópia ASCII do binário.")

        browse_btn = ctrl["buttons"].get("...")
        loaded_via_dialog = False
        if browse_btn:
            _click_dialog_button(ctrl["main_hwnd"], browse_btn)
            for _ in range(20):
                time.sleep(0.2)
                if self._handle_open_file_dialog(load_path, owner_hwnd=ctrl["main_hwnd"]):
                    loaded_via_dialog = True
                    time.sleep(0.4)
                    break
        if not loaded_via_dialog:
            _set_window_text(ctrl["file_hwnd"], str(load_path))
            time.sleep(0.25)

        verify_ctrl = self.inspect_controls(ctrl["main_hwnd"])
        if load_path.name not in verify_ctrl["file_text"]:
            raise RuntimeError(f"Falha ao carregar caminho do binário no PCMflash: '{verify_ctrl['file_text']}'")

        base_len = len(verify_ctrl["log_text"])
        self.capture_screenshot(ctrl["main_hwnd"], "write_ready")
        self._emit("write_active", 10, "INICIANDO GRAVAÇÃO NA ECU — NÃO DESLIGUE A IGNIÇÃO!", {"flash_active": True})
        _click_dialog_button(ctrl["main_hwnd"], btn_write)

        res = self._wait_operation_completion(
            ctrl["main_hwnd"],
            base_len,
            timeout_sec=420.0,
            op_label="write_map",
            auto_confirm_start=True,
        )
        res["audit"] = audit
        return res


if __name__ == "__main__":
    print(json.dumps({
        "dongle": check_license_dongle(),
        "pcmflash_exe": str(find_pcmflash_exe()),
        "j2534": check_rotp_j2534_registered(),
        "verified_bins": list_verified_binaries(),
    }, indent=2, ensure_ascii=False))
