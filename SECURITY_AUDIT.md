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

## 4. Deep adversarial hardening (Round 2: `F-01`..`F-18`)

A second line-by-line adversarial review identified 18 deeper state-machine, bypass, concurrency, Win32, TLS, and operational issues (including 7 executable PoCs). All 18 findings are resolved and covered by automated regression proofs in `tests/test_security_hardening.py`:

| ID | Area | Remediation implemented | Status |
| :--- | :--- | :--- | :---: |
| **F-01** | `SIM_GREEN` arm bypass & TTL (`PoC-6`) | `/api/arm-write` rejects `SIM_GREEN` (real `GREEN` only), enforces `WRITE_ARM_TTL_S` (`120 s`), and auto-disarms immediately on WebSocket disconnect, `simulated` transitions, or Gate drops below `GREEN` | **PASS** |
| **F-02** | Live ECU cross-check & backup gate | Real writes require both a verified original backup in `backups/` and a non-simulated live `Identify` whose `SW/Cal` matches the target binary | **PASS** |
| **F-03** | Out-of-band human write approval | Replaced in-band `human_confirmed: true` with a 2-step out-of-band challenge (`POST /api/request-write-approval` -> 6-digit code delivered to Android screen + local Hub console -> physical approval via Edge WS or `POST /api/approve-write` -> single-use `approval_token`) | **PASS** |
| **F-04** | DNS Rebinding & default auth (`PoC-7`) | Hub auto-generates a mandatory CSPRNG `ROTP_AUTH_TOKEN` on startup unless `ROTP_ALLOW_INSECURE_NO_AUTH=1` is explicitly set, syncs it to user-local IPC file for the DLL, and validates `Host` strictly against loopback + local LAN IP | **PASS** |
| **F-05** | 4 CAN/UDS filter bypasses (`PoC-1..4`) | Dual ISO15765/ISO-TP inspection regardless of spoofed `ProtocolID`, 29-bit CAN ID coverage (`> 0x7FF`), blocking ALL `0x31` routines plus `0x2F` and `0x14` in `READ_ONLY`, ISO-TP 4KB+ Extended First Frame decoding (`10 00 <4B len>`), and strict CCP `0x6A0` read allowlist | **PASS** |
| **F-06** | Android reconnect storm | Monotonic `tunnelGen` generation counter + thread `interrupt()` in `RotpForegroundService.stopTunnel()` prevents stale supervisor threads from fighting new connections | **PASS** |
| **F-07** | WebSerial dedup, mutex & session guard | Added 64-entry LRU `seqReplyCache`, serialized `rpcQueue` + `_writeLock` USB mutex, disabled `atr 16` VBATT polling during `udsSessionMode !== 1`, handled `0x11` reset & KWP `0x85/0x86`, and enforced `VID 0x0403 / PID 0xCC4D` filters | **PASS** |
| **F-08** | PCMflash modal false abort (`PoC-5`) | Refined abort keywords to unambiguous fatal/error/low-voltage phrases so legitimate precautionary write prompts (`Warning! Make sure battery voltage is stable. Do you want to write?`) classify as `confirm` | **PASS** |
| **F-09** | Win32 `BM_CLICK` & PID-scoped dialogs | Switched `Verify&Fix CRC` toggle to `BM_CLICK`, scoped `#32770` Open/Save dialogs strictly to PCMflash's Process ID, and targeted Common Dialog filename IDs `0x047C` / `0x0480` | **PASS** |
| **F-10** | Native `wss://` & `https://` in Android | Added `SSLSocketFactory` + `HostnameVerifier` to `SimpleWebSocketClient` and proper `wss://`/`https://` URL parsing in `RotpForegroundService` | **PASS** |
| **F-11** | DLL `SeqCounter`, CLR resolve & token sync | Replaced 26.8 s tick mask with 31-bit `Guid` random seed, added `<Module>::.cctor` `AppDomain.AssemblyResolve` in `ROTPPhoneJ2534.il`, synced local `session_token` with automatic `401` refresh, and aligned `PCMFLASH_EXE` in `install_rotp_admin.ps1` | **PASS** |
| **F-12** | Filter HW IDs, multi-channel & ISO-TP | Tracked actual Tactrix `arf` hardware filter IDs (`FilterRecord`), isolated per-channel CAN/ISO15765 queues, preserved initial data bytes in `ST_START` without `ST_END`, and paused TesterPresent during `0x31` / NRC `0x78` | **PASS** |
| **F-13** | Android USB permissions & detach filter | Registered `ACTION_USB_PERMISSION` with `RECEIVER_NOT_EXPORTED`, checked `EXTRA_DEVICE` VID/PID on `DETACHED` so unrelated USB hubs never drop Tactrix, and removed generic CDC classes from `usb_device_filter.xml` | **PASS** |
| **F-14** | False `12.60 V` & `11.80 V` UI fallbacks | Removed hardcoded `12600`/`12.60 V` fallbacks and updated thresholds to `12.50 V` across `tuner.html`, `client.html`, and `tactrix_webserial.js` | **PASS** |
| **F-15** | Safe server restart guard | `scripts/start_rotp_server.bat` queries `/api/status` and refuses to kill port `9254` if `flash_active == true` (or unverified without `ROTP_FORCE_KILL=1`) | **PASS** |
| **F-16** | Pre-Flight `60 s` TTL & live `READ_VBATT` | Aligned `compute_gate()` Pre-Flight staleness check to `CERT_TTL_S = 60 s` and added fresh `READ_VBATT` RPC right before write approval/arming | **PASS** |
| **F-17** | RoadTestLogger ISO-TP compliance | Handled NRC `0x78` (`ResponsePending`) by extending deadline instead of failing, and validated 4-bit Consecutive Frame sequence numbers (`0x21..0x2F`) | **PASS** |
| **F-18** | Persistent Android debug keystore | Moved `local_debug.keystore` outside `build_fast/` (into `%LOCALAPPDATA%\rotp-edge-build`) so `adb install -r` retains consistent signing across rebuilds without polluting the repository | **PASS** |

---

## 5. Independent Adversarial Audit Remediation (Round 3: `NB-01`..`NB-11`)

An independent adversarial audit verified `F-01`..`F-18` and uncovered 11 additional edge-case bypasses and operational hazards across reverse proxies, unpadded CAN frames, fail-open voltage readings, `pt-BR` Win32 dialogs, and Android OOB approval UX. All 11 findings are closed and covered by `tests/test_security_hardening.py`:

| ID | Area | Remediation implemented | Status |
| :--- | :--- | :--- | :---: |
| **NB-01** | End-to-end Android/Web/Skill OOB UX | Wired `MainActivity.confirmAndWriteMap()` -> `requestWriteApproval()` -> dedicated approval dialog (`checkPendingWriteApprovalDialog`) + separate notification ID `1793` -> `sendWriteApprovalDecision()` -> `write_approval_ack` -> `write_map(approval_token)`, cleared `pending_write_approval` on decision, handled `write_approval_request` in `client.html`, and updated `SKILL.md` | **PASS** |
| **NB-02** | Reverse-proxy `/j2534` & loopback WS OOB guard | `/j2534` rejects `X-Forwarded-For`/`Forwarded`/`X-Real-IP` (`403`), `/ws/tunnel` tracks proxied peer IPs and clears `pending_write_approval`/`ecu_info`/`preflight` on client changes, and loopback `127.0.0.1` WS peers cannot receive `operator_code` or self-approve via `write_approval_decision` | **PASS** |
| **NB-03** | Unpadded `DLC < 8`, `<0x600`, `0x7F0..0x7FF`, `0x85` | `_extract_uds_candidates()` unconditionally decodes ISO-TP PCI frames for all `DLC >= 2`, `_contains_destructive_uds()` blocks raw `<0x600` frames, covers `0x600..0x7FF` + 29-bit IDs, and adds `0x85` (`ControlDTCSetting`) | **PASS** |
| **NB-04** | Stale `ecu_info` & self-backup exclusion | Replaced `STATE.ecu_info.update()` with full dict replacement on `identify`, invalidated `ecu_info` on USB detach/WS drop/`simulated` switch/failed `identify`, enforced `ECU_ID_TTL_S` (`600 s`), and excluded target path from `has_verified_backup()` | **PASS** |
| **NB-05** | Fail-closed `READ_VBATT` (`0 mV` OBD unplug) | Accepted `mv >= 0` (including `0 mV`) and failed closed to `0 mV` on RPC/USB errors across `TactrixUsbDriver.java`, `tactrix_webserial.js`, and `_refresh_live_vbatt()` | **PASS** |
| **NB-06** | `pt-BR` `"Cancelar"` & PID-scoped modal finder | Added `select_abort_dialog_button()` supporting `"Cancelar"` and never clicking `"OK"` on multi-button dialogs; scoped `find_modal_popups()` strictly to PCMflash's Process ID | **PASS** |
| **NB-07** | Simulator isolation & `job_lock` serialization | Removed `flash_active=True` from simulated `write_map`, always reset `write_armed=False` in `finally`, serialized `/api/run-full-workflow` under `STATE.job_lock`, locked `btnUsbScan` during `flashActive`, and ignored USB attach auto-open while simulated/flashing | **PASS** |
| **NB-08** | WebSerial `closeDevice()` state reset | Cleared `_openChannels`, `_filterMap`, `_fcTxIds`, `_isoPartial`, and `nextFilterId` on `atz` reset in `closeDevice()` | **PASS** |
| **NB-09** | `uvicorn` token sync, Hotspot, CSWSH & scripts | Synced `session_token` at module import, whitelisted all local IPv4 interfaces in `_get_allowed_hosts()`, validated `Origin` in `_check_ws_auth()`, expanded `start_rotp_server.bat` active-session checks, and loaded `session_token` in `run_preflight_check.ps1` | **PASS** |
| **NB-10** | UAC space-quoting & env forwarding | Quoted `$PSCommandPath` and forwarded `-PcmFlashExe`/`-PcmFlashDir` across UAC elevation in `install_rotp_admin.ps1` | **PASS** |
| **NB-11** | Channel 5 queue, `fcTxIds` refcount & UI auth | Gated `ROTPBridgeCore.cs` `LocalRxQueue` drain to `channelID == 5`, reference-counted `fcTxIds` and reset MTA on CCP error in both drivers, stopped `client.html` reconnect loop on `1008`, and handled `401` cleanly in `tuner.html` | **PASS** |
| **R3-01..03** | Stock rollback, `Read DTC` ISO-TP & IPv6 `::1` | Permitted stock rollback via genuine `ECU_LIVE_READ_*` backups, gated ISO-TP First Frame decoding on `DLC >= 8` (and 1-byte SF on `0x37`/ch5) so `0x19` Read DTC & OBD-II PIDs never false-positive, fixed IPv6 `::1`/`proxy:127.0.0.1` loopback parsing, and gated `X-Forwarded-For` trust on `ROTP_TRUST_LOCAL_PROXY=1` | **PASS** |

---

## 6. Re-running the audit locally

```powershell
# 12-point security, privacy, scope, and binary integrity audit
python scripts\security_audit.py

# 46-point runtime security hardening regression suite (B-01..B-14 + F-01..F-18 + NB-01..NB-11 + R3-01..R3-03)
python tests\test_security_hardening.py

# Automated resilience and safety test suite
python tests\test_rotp_v11_resilience.py

# End-to-end 8-stage virtual ECU simulation
python tests\test_full_remap_workflow.py
```
