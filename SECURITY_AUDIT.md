# Security Audit Report

Mapping of the 12 public-release security gates checked prior to publishing this repository, together with automated verification results.

---

## 1. Security checkpoints mapped

```mermaid
flowchart LR
    subgraph PRIV["Privacy and Third-Party Hygiene"]
        P1["1. Local OS paths and usernames"]
        P2["2. Secrets, keys, and emails"]
        P3["3. Personal and third-party references"]
        P4["4. Private artifacts (.keystore / .env / .ori)"]
    end

    subgraph SCOPE["Scope and Binary Integrity"]
        S1["5. Zero map-creation internals"]
        S2["6. Binary privacy (.bin with 0 VIN)"]
        S3["7. SHA-256 + 62/62 checksums"]
        S4["8. License and hardware disclaimer"]
    end

    subgraph SEC["Network and Hardware Safety"]
        N1["9. Default READ_ONLY lock (write_armed=False)"]
        N2["10. Loopback-only guard on /j2534"]
        N3["11. Optional LAN auth token (ROTP_AUTH_TOKEN)"]
        N4["12. Clean Git history and neutral commit identity"]
    end
```

---

## 2. Verification results

Validated with `python scripts/security_audit.py`, `python tests/test_rotp_v11_resilience.py`, and `python tests/test_full_remap_workflow.py`.

| # | Checkpoint | Risk mitigated | Remediation / Verification | Status |
|---:|---|---|---|:---:|
| 01 | **Local OS paths** | Exposure of local usernames or private directories | Replaced hardcoded paths with environment variables (`PCMFLASH_EXE`, `ANDROID_HOME`, `JAVA_HOME`, `ROTP_STAGE_DIR`, `ROTP_BACKUPS_DIR`) | **PASS** |
| 02 | **Secrets, tokens, and emails** | Leaking API keys, private keys, or personal emails | Full regex scan across all text files + `.gitignore` blocking `.env`, `*.pem`, `*.key`, `*.keystore` | **PASS** |
| 03 | **Personal and third-party references** | Identifying personal devices, locations, or third parties | Stripped all specific device/location/third-party mentions; Android package standardized to `com.rotp.edge` | **PASS** |
| 04 | **Keystores and compiled binaries** | Publishing signing keys (`debug.keystore`), `.apk`, `.dll`, `.exe`, or `.ori` dumps | Excluded from repository; `build_dll.ps1` and `build_apk.ps1` compile cleanly on demand | **PASS** |
| 05 | **Strict scope (zero map creation)** | Exposing reverse engineering, table offsets, or tuning scripts | Removed all calibration table details and build scripts; repository covers read/audit/write only | **PASS** |
| 06 | **Hardcoded LAN IPs** | Exposing private network topology | Dynamic LAN IP detection in `tunnel_hub.py`; only generic placeholder `192.168.1.100` in examples and editable fields | **PASS** |
| 07 | **Default `READ_ONLY` interlock** | Accidental ECU write on server startup | `write_armed = False` on boot and automatically reset in `finally`; blocks UDS `0x10 0x02`, `0x31 FF00`, `0x34`, `0x36`, and `0x37` | **PASS** |
| 08 | **Loopback guard on `/j2534`** | Unauthorized remote J2534/CAN injection over LAN | `POST /` and `POST /j2534` return **HTTP `403`** for any non-loopback client (`127.0.0.1` / `::1` only) | **PASS** |
| 09 | **Optional LAN auth (`ROTP_AUTH_TOKEN`)** | Unauthenticated control access on shared Wi-Fi | Constant-time token validation (`hmac.compare_digest`) across HTTP APIs and WebSockets (`/ws/tunnel`, `/ws/status`) | **PASS** |
| 10 | **Release `v1.4` forensic check (`.bin`)** | Distributing truncated (`1.5 MB`) or checksum-broken image | Verified: exact `2,097,152 bytes`, `62/62` valid `sum16` blocks, upper bank intact, `SHA-256` matches `SHA256SUMS.txt` | **PASS** |
| 11 | **Release `v1.4` binary privacy** | Leaking vehicle VIN, immobilizer keys, or watermarks | String inspection confirmed `0` VIN, `0` emails, and `0` third-party marks (VIN/immo live in separate EEPROM/DFLASH) | **PASS** |
| 12 | **License, disclaimer, and Skill** | Misuse without hardware risk awareness | `LICENSE` (MIT + Automotive Hardware Disclaimer) and `.agents/skills/ecu-safe-read-write/SKILL.md` validated | **PASS** |

---

## 3. Application, protocol, and runtime security hardening

In addition to the 12 public-release privacy and integrity checks above, an engineering review audited the runtime protocol, HTTP/WebSocket handlers, Win32 automation, C# J2534 DLL, and Android edge service. All 14 findings are closed and covered by automated regression tests in `tests/test_security_hardening.py`:

| ID | Area | Control implemented | Status |
| :--- | :--- | :--- | :---: |
| **B-01** | `READ_ONLY` interlock & telemetry | Server enforces `write_armed=False` unconditionally (never bypassed by client-reported `simulated: true`) and validates `client_telemetry` against a strict field/type whitelist | **PASS** |
| **B-02** | Virtual workflow physical-USB guard | `/api/run-full-workflow` rejects requests with HTTP `409` when physical USB is open (`simulated=False`), unconditionally commands `enable_sim_ecu` before arming, and restores `write_armed` in `finally` | **PASS** |
| **B-03** | Destructive CAN/UDS/CCP filter | `_contains_destructive_uds()` inspects ISO15765 and Raw CAN ISO-TP (SF/FF) across `0x700..0x7EF` (including `0x7DF` broadcast, `0x7E0` ECU, `0x7E1` TCU), blocks `0x10 0x02`, `0x11`, `0x28`, `0x2E`, `0x31 FF00/FF01`, `0x34`, `0x36`, `0x37`, `0x3D`, and blocks CCP `0x6A0` write/erase commands (`0x03/0x10/0x18/0x22/0x23`) while permitting read commands | **PASS** |
| **B-04** | Localhost CSRF on `/j2534` & `/api/*` | `/j2534` rejects browser `Origin`/`Sec-Fetch-*` headers (HTTP `403`), enforces strict `Content-Type: application/json` (HTTP `415`), and requires `X-ROTP-Token` when `ROTP_AUTH_TOKEN` is set; mutating `/api/*` endpoints reject cross-site origins | **PASS** |
| **B-05** | Web cockpit XSS prevention | Removed all `innerHTML` log sinks in `web/tuner.html` and `web/client.html` (replaced with `createElement` + `textContent`) and sanitized WebSocket `kind`/`session` identifiers on the server | **PASS** |
| **B-06** | Active-flash WebSocket takeover lock | `GET /` serves the read-only cockpit (`tuner.html`); `web/client.html` requires an explicit user button click; `/ws/tunnel` rejects competing connections with close code `1013` while `flash_active` or another host holds the tunnel | **PASS** |
| **B-07** | Battery voltage gate alignment | `compute_gate()` enforces `MIN_WRITE_VBATT_V = 12.50 V` (`ROTP_MIN_WRITE_VBATT`), matching documentation, skill gates, and Android UI thresholds | **PASS** |
| **B-08** | Multi-message atomic CRC32 | Hub attaches per-frame `crc32` to every item in `write_msgs`; Android and WebSerial drivers verify all frames before transmitting frame `0`, aborting atomically with `0x99` (`sent=0`) on any mismatch | **PASS** |
| **B-09** | PCMflash Win32 modal classifier | Replaced generic substring auto-confirm with `classify_pcmflash_modal()`: aborts on error/warning/unusual dialogs, only confirms an explicit allowlist of expected Module `[19]` prompts, and leaves unknown modals untouched | **PASS** |
| **B-10** | DLL `seq_id` & wire protocol docs | `ROTPBridgeCore.cs` generates monotonic `seq_id` values and forwards `X-ROTP-Token` so `/j2534` `SequenceDeduplicator` operates end-to-end; `PROTOCOL_SPEC_ROTP_V1.md` distinguishes active JSON envelopes from the reference binary `ROTPFrame` codec | **PASS** |
| **B-11** | J2534 `PassThruStopMsgFilter` | Wired `PassThruStopMsgFilter` end-to-end (`stop_filter` -> `atf<ch> 0 <fid>`) in the C# DLL, Android driver, and WebSerial driver; documented `PassThruStartPeriodicMsg` scope | **PASS** |
| **B-12** | Multi-ECU audit profile & RSA note | Added optional `profile="generic"` (`ROTP_ECU_PROFILE=generic`) alongside strict default `tc1767_me1792`, and clarified that Python performs structural non-empty RSA checks while PCMflash performs cryptographic verification | **PASS** |
| **B-13** | Android 15 FGS, thread safety & USB | Switched `RotpForegroundService` to `connectedDevice` with `onTimeout()`, migrated `isoPartial`/`fcTxIds` to `ConcurrentHashMap`, moved `RoadTestLogger` audio alarms off the 50 Hz CAN thread, and restricted USB discovery strictly to Tactrix `VID 0x0403 / PID 0xCC4D` | **PASS** |
| **B-14** | WebSocket handshake timeout & RFC 6455 | `SimpleWebSocketClient` enforces a `5000 ms` handshake timeout, validates RFC 6455 `Sec-WebSocket-Accept` (SHA-1 + Base64) before clearing timeout, and UI text accurately notes TLS requires `wss://` | **PASS** |

---

## 4. Re-running the audit locally

```powershell
# 12-point security, privacy, scope, and binary integrity audit
python scripts\security_audit.py

# 14-point runtime security hardening regression suite (B-01..B-14)
python tests\test_security_hardening.py

# Automated resilience and safety test suite
python tests\test_rotp_v11_resilience.py

# End-to-end 8-stage virtual ECU simulation
python tests\test_full_remap_workflow.py
```
