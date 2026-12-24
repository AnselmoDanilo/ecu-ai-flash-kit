#!/usr/bin/env python3
"""
Automated Security, Privacy & Integrity Audit for ECU AI Flash Kit.

Checks 12 mandatory public-repository security gates:
  1. No personal filesystem paths (e.g., C:\\Users\\<name>, /Users/<name>, OneDrive).
  2. No secrets, tokens, private keys, or real email addresses.
  3. No sensitive binary/build artifacts (.keystore, .apk, .dll, .exe, .env, .ori).
  4. No map-creation / reverse-engineering internals leaked in public repo.
  5. No hardcoded non-placeholder LAN IPs (only 127.0.0.1 and example 192.168.1.100 allowed).
  6. Safe default write interlock (write_armed = False on boot).
  7. Loopback-only enforcement on /j2534 RPC endpoint.
  8. Optional LAN Auth Token support (ROTP_AUTH_TOKEN) present on Control Plane & WS.
  9. Release binary forensic integrity (exact 2,097,152 B, 62/62 checksums, SHA-256 match).
 10. Release binary privacy check (zero VIN / email / watermark strings inside .bin).
 11. Agent Skill (.agents/skills/ecu-safe-read-write/SKILL.md) valid YAML frontmatter.
 12. License & Automotive Hardware Safety Disclaimer present.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))

import pcmflash_controller as pcm

SKIP_DIRS = {".git", "__pycache__", "build_fast", "build", "logs", "backups"}
TEXT_EXTS = {".py", ".md", ".txt", ".java", ".cs", ".il", ".ps1", ".bat", ".xml", ".html", ".js", ".json", ".yml", ".yaml"}
FORBIDDEN_EXTS = {".keystore", ".jks", ".p12", ".pem", ".key", ".apk", ".idsig", ".dll", ".exe", ".ori", ".xdf", ".kp", ".a2l"}

ALLOWED_PLACEHOLDER_IPS = {"127.0.0.1", "0.0.0.0", "192.168.1.100", "8.8.8.8"}


def iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts):
            continue
        files.append(p)
    return files


def main() -> int:
    files = iter_repo_files()
    results: list[tuple[str, bool, str]] = []

    # 1. Personal paths check
    path_rx = re.compile(r"(?:C:\\Users\\|/Users/|OneDrive|\\Desktop\\|Área de Trabalho)", re.IGNORECASE)
    path_hits: list[str] = []
    for f in files:
        if f.name == "security_audit.py" or f.suffix.lower() not in TEXT_EXTS:
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        for ln, line in enumerate(txt.splitlines(), 1):
            if path_rx.search(line):
                path_hits.append(f"{f.relative_to(ROOT)}:{ln}")
    results.append(("01. Zero personal OS paths", len(path_hits) == 0, ", ".join(path_hits[:5]) or "Clean"))

    # 2. Secrets, private keys & personal emails
    secret_rx = re.compile(
        r"(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,}|"
        r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|"
        r"[a-zA-Z0-9._%+-]+@(?:gmail|hotmail|outlook|yahoo|icloud|proton)\.[a-z]{2,})",
        re.IGNORECASE,
    )
    secret_hits: list[str] = []
    for f in files:
        if f.name == "security_audit.py" or f.suffix.lower() not in TEXT_EXTS:
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        for ln, line in enumerate(txt.splitlines(), 1):
            if secret_rx.search(line):
                secret_hits.append(f"{f.relative_to(ROOT)}:{ln}")
    results.append(("02. Zero secrets, keys or personal emails", len(secret_hits) == 0, ", ".join(secret_hits[:5]) or "Clean"))

    # 3. Forbidden build/keystore/dump artifacts
    bad_files = [str(f.relative_to(ROOT)) for f in files if f.suffix.lower() in FORBIDDEN_EXTS or f.name.startswith(".env")]
    results.append(("03. Zero keystores, compiled binaries or .env files", len(bad_files) == 0, ", ".join(bad_files[:5]) or "Clean"))

    # 4. Zero map-creation / reverse-engineering internals
    cal_rx = re.compile(
        r"\b(?:KRKTE|KFZW|KFZWOP|KFZWMN|KFZWTMOT|LAMFA|KFLBTS|KFPED|CVVT|WPED|TVSA|KFMIOP|KFKHFM|"
        r"Ghidra|TunerPro|WinOLS|DAMOS|ori_extracted|build_stage1|0x0544A2|0x053298|0x054E62)\b",
        re.IGNORECASE,
    )
    cal_hits: list[str] = []
    for f in files:
        if f.name == "security_audit.py" or f.suffix.lower() not in TEXT_EXTS:
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        for ln, line in enumerate(txt.splitlines(), 1):
            if cal_rx.search(line):
                cal_hits.append(f"{f.relative_to(ROOT)}:{ln}")
    results.append(("04. Zero map-creation / calibration internals", len(cal_hits) == 0, ", ".join(cal_hits[:5]) or "Clean"))

    # 5. Hardcoded LAN IPs check
    ip_rx = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
    ip_hits: list[str] = []
    for f in files:
        if f.name == "security_audit.py" or f.suffix.lower() not in TEXT_EXTS:
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        for ln, line in enumerate(txt.splitlines(), 1):
            for ip in ip_rx.findall(line):
                if ip not in ALLOWED_PLACEHOLDER_IPS:
                    ip_hits.append(f"{f.relative_to(ROOT)}:{ln} ({ip})")
    results.append(("05. Zero hardcoded personal LAN IPs", len(ip_hits) == 0, ", ".join(ip_hits[:5]) or "Clean (only placeholder 192.168.1.100)"))

    # 6-8. Hub security controls check
    hub_txt = (ROOT / "server" / "tunnel_hub.py").read_text(encoding="utf-8")
    interlock_ok = "self.write_armed: bool = False" in hub_txt and "DESTRUCTIVE_UDS_SIDS" in hub_txt
    loopback_ok = "if not _is_loopback(client_host):" in hub_txt and "status_code=403" in hub_txt
    auth_ok = "ROTP_AUTH_TOKEN" in hub_txt and "hmac.compare_digest" in hub_txt
    results.append(("06. Safe READ_ONLY interlock default (write_armed=False)", interlock_ok, "Verified in server/tunnel_hub.py"))
    results.append(("07. Loopback-only guard on /j2534 RPC endpoint", loopback_ok, "HTTP 403 for non-loopback hosts"))
    results.append(("08. Optional LAN Auth Token (constant-time HMAC compare)", auth_ok, "ROTP_AUTH_TOKEN supported on API & WS"))

    # 9-10. Release binary forensic & privacy audit
    rel_bin = ROOT / "releases" / "v1.4" / "Hyundai_Azera_HG_3.0_V6_ME17.9.2_E32_v1.4_2MB.bin"
    sha_file = ROOT / "releases" / "v1.4" / "SHA256SUMS.txt"
    audit = pcm.audit_flash_binary(rel_bin)
    expected_sha = sha_file.read_text(encoding="ascii").strip().split()[0].lower() if sha_file.exists() else ""
    bin_ok = bool(audit.get("ok")) and audit.get("sha256", "").lower() == expected_sha
    results.append((
        "09. Release v1.4 binary forensic audit (2.0 MB + 62/62 cks + SHA-256)",
        bin_ok,
        f"size={audit.get('size_bytes')} cks={audit.get('checksums_valid')}/62 sha={audit.get('sha256_short')}",
    ))

    raw_bin = rel_bin.read_bytes() if rel_bin.exists() else b""
    vin_hits = re.findall(rb"KMH[A-Z0-9]{14}", raw_bin)
    mail_hits = re.findall(rb"[A-Za-z0-9._%+-]+@(?:gmail|hotmail|outlook)\.com", raw_bin, re.IGNORECASE)
    bin_priv_ok = len(vin_hits) == 0 and len(mail_hits) == 0
    results.append(("10. Release v1.4 binary privacy (0 VIN / 0 email)", bin_priv_ok, "0 VIN, 0 email strings in PFLASH"))

    # 11. Agent Skill structure
    skill_path = ROOT / ".agents" / "skills" / "ecu-safe-read-write" / "SKILL.md"
    skill_txt = skill_path.read_text(encoding="utf-8") if skill_path.exists() else ""
    skill_ok = skill_txt.startswith("---\n") and "name: ecu-safe-read-write" in skill_txt and "description:" in skill_txt
    results.append(("11. Valid Agent Skill (.agents/skills/ecu-safe-read-write/SKILL.md)", skill_ok, "Valid YAML frontmatter + references"))

    # 12. License & Disclaimer
    lic_txt = (ROOT / "LICENSE").read_text(encoding="utf-8") if (ROOT / "LICENSE").exists() else ""
    lic_ok = "MIT License" in lic_txt and "SAFETY DISCLAIMER" in lic_txt
    results.append(("12. MIT License + Automotive Hardware Safety Disclaimer", lic_ok, "Present in LICENSE"))

    print("=========================================================================")
    print("  ECU AI FLASH KIT — PUBLIC RELEASE SECURITY AUDIT")
    print("=========================================================================")
    passed = 0
    for name, ok, detail in results:
        tag = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        print(f"  [{tag}] {name}\n         -> {detail}")
    print("-------------------------------------------------------------------------")
    print(f"  RESULT: {passed}/{len(results)} CHECKS PASSED")
    print("=========================================================================")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
