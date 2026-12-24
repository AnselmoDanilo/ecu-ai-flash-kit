# Detailed Architecture Guide: AI-Assisted ECU Reading and Writing

This document explains the end-to-end engineering architecture, automotive bus protocols, safety interlocks, and operational sequence for reading (`Read`) and writing (`Write`) an ECU with an AI agent orchestrating the checks.

> [!NOTE]
> Scope boundary: this guide covers communication, integrity verification, flashing safety, and post-flash checks only. Reverse engineering and calibration map authoring are intentionally out of scope.

---

## 1. Six-layer architecture

OBD-II ECU flashing typically fails for one of two reasons:

1. **Operational mistakes:** selecting a truncated file (`1.5 MB` instead of `2.0 MB`), picking the wrong module, unchecking `Verify&Fix CRC`, low battery voltage, or flashing without an original backup.
2. **Transport failures:** corrupted bytes in transit, a brief Wi-Fi hiccup mid-write, an ECU diagnostic session timeout (`S3_Server = 5 s`), or duplicate block execution after a retry.

Separating the system into six layers isolates and prevents both failure modes:

```mermaid
sequenceDiagram
    autonumber
    actor H as Human Operator
    participant AI as AI Agent (Skill)
    participant CTL as pcmflash_controller.py
    participant PCM as PCMflash [Mod. 19]
    participant DLL as ROTPPhoneJ2534.dll
    participant HUB as ROTP Hub (9254)
    participant APP as Android Edge App
    participant TAC as Tactrix OpenPort 2.0
    participant ECU as ECU (CAN 500 kbps)

    Note over HUB: Always boots locked: write_armed = False (READ_ONLY)
    H->>AI: Request ECU read or write prep
    AI->>HUB: POST /api/preflight (100 pings + VBATT)
    HUB->>APP: 100x srv_ping + READ_VBATT (Pin 16)
    APP->>TAC: atr 16 (read battery voltage)
    TAC-->>APP: 13.45 V
    APP-->>HUB: p95 RTT = 5.2 ms | 0% loss | 13.45 V
    HUB-->>AI: tunnel_health_cert.json = GREEN

    AI->>CTL: run_identify() + audit_flash_binary(target.bin)
    CTL->>PCM: Select ROTP interface, Module [19], Verify&Fix CRC ON
    PCM->>DLL: PassThruWriteMsgs (0x7E0: 0x1A 0x80)
    DLL->>HUB: POST http://127.0.0.1:9254/j2534
    HUB->>APP: WebSocket ROTP/1.1 (SeqID + CRC32)
    APP->>TAC: USB-OTG CDC-ACM
    TAC->>ECU: ISO 15765 (CAN 500 kbps)
    ECU-->>AI: HW 17920002 | SW GHG-BB0DQSB0C000 | Cal 1792ECAA | CVN

    AI->>H: Present full summary (file, SHA-256, GREEN gate, VBATT)
    H->>AI: Explicit confirmation to write
    AI->>HUB: POST /api/control/command (action=write_map, human_confirmed=true)
    Note over HUB: Unlocks write_armed = True only now
    HUB->>CTL: run_write_map() -> PCMflash Write
    Note over APP,ECU: During Write: validates CRC32, zeroes RAM, injects 0x3E 0x80 if link stalls
    PCM-->>CTL: Erasing -> Transfering -> Verification -> Validation -> Completed successfully
    Note over HUB: finally block automatically restores write_armed = False
    AI->>H: Instruct ignition OFF 15s -> ON -> Verify new CVN and 0 DTCs
```

---

## 2. What the AI automates vs. what stays locked

The AI follows the deterministic runbook in [`.agents/skills/ecu-safe-read-write/SKILL.md`](../.agents/skills/ecu-safe-read-write/SKILL.md).

### Automated by the AI
1. **Host readiness check:** verifies `PCMflash` path, USB license dongle presence, 32-bit `ROTPPhoneJ2534.dll` registry entry, and local subnet firewall rule on TCP `9254`.
2. **Pre-Flight network and voltage check:** executes 100 LAN pings, reads live OBD-II pin 16 voltage (`VBATT`), and parses `logs/tunnel_health_cert.json`.
3. **ECU identification and backup (`Read`):** runs `Identification` and `Read`, confirming exact `Hardware`, `SW Version`, and `Calibration` match.
4. **Forensic binary audit:** runs `audit_flash_binary()` to verify exact size (`2,097,152 B`), `62/62` `sum16` checksum blocks, upper-bank structural integrity, and `SHA-256`.
5. **Monitoring and post-flash check:** tracks live progress phases from PCMflash, stores timestamped screenshots, prompts the ignition cycle (`OFF 15 s -> ON`), and checks the updated `CVN` and `0` DTCs.

### Hard-blocked in code (AI cannot bypass)
- **Unconfirmed writes:** `/api/control/command` and `run_write_map()` reject any write unless `human_confirmed == True` and `gate_status == "GREEN"`.
- **Invalid binaries:** truncated `1.5 MB` images, bad checksums, wrong `SW/Cal`, or mismatched `SHA-256` hashes are rejected before PCMflash touches the file.
- **Mid-flash interference:** while `flash_active == True`, concurrent jobs and `disarm` calls return HTTP `409 Conflict`.

---

## 3. Automotive protocols under the hood

### 3.1. Identification (`0x1A`) and diagnostics (`OBD-II / UDS`)
`PCMflash` queries `0x7E0` (ECU replies on `0x7E8`) over **ISO 15765-2 (ISO-TP)** at `500 kbps`, retrieving `Hardware`, `ECU`, `SW Version`, `Calibration`, and `CVN` (*Calibration Verification Number*). A successful write of a different calibration produces a new `CVN` after the ignition cycle.

### 3.2. Full backup read (`Read` — `2.0 MB` via Turbo CCP Batch)
On Bosch `ME(G)17.9.2` ECUs, OBD reading uses **CCP** (*CAN Calibration Protocol*, IDs `0x6A0` / `0x6A1`), returning only `5 bytes` per CAN frame. Round-tripping ~420,000 individual frames over Wi-Fi would take hours.

To solve this:
- When `ROTPBridgeCore.cs` sees a `CCP UPLOAD (0x04)` frame on `0x6A0`, it triggers a **`ccp_read_chunk`** macro asking for up to **`2,500 bytes` (`500` CAN frames)** in a single request;
- The Android edge driver (`TactrixUsbDriver.java`) executes all 500 frames locally over USB-OTG (`< 1 ms` per frame) and returns the assembled chunk in one WebSocket reply;
- The 32-bit DLL feeds `PCMflash` from an in-memory queue transparently.

### 3.3. Writing (`Write` — UDS `0x10 / 0x27 / 0x31 / 0x34 / 0x36 / 0x37 / 0x11`)
With a `GREEN` gate, `Verify&Fix CRC = ON`, and explicit operator approval, `PCMflash` runs the standard sequence:
1. `0x10 0x02` (`ProgrammingSession`): switches the ECU into programming mode.
2. `0x27` (`SecurityAccess`): performs *Seed/Key* authentication with the ECU.
3. `0x31 0x01 0xFF 0x00` (`Erase`): erases the target flash sector.
4. `0x34` (`RequestDownload`) + `0x36` (`TransferData`): streams verified flash blocks.
5. `0x37` (`RequestTransferExit`) + `0x31 0x01 0xFF 0x01` (`Validation`): ECU verifies internal checksums.
6. `0x11 0x01` (`ECUReset`): resets the controller upon completion (`Completed successfully`).

---

## 4. Five-layer safety design

| # | Control | Location | Failure prevented |
|---:|---|---|---|
| 1 | **Default `READ_ONLY` interlock** | `server/tunnel_hub.py` | Blocks `0x10 0x02`, `Erase (0x31 FF00)`, `0x34`, `0x36`, and `0x37` on physical USB while `write_armed=False` |
| 2 | **Loopback `/j2534` + `ROTP_AUTH_TOKEN`** | `server/tunnel_hub.py` | `/j2534` returns HTTP `403` to any non-loopback origin; control APIs and WebSockets support constant-time token verification (`hmac.compare_digest`) |
| 3 | **Forensic `2.0 MB` binary gate** | `server/pcmflash_controller.py` | Rejects `1.5 MB` dumps, artificial `0x00/0xFF` padding, broken checksums, mismatched `SW/Cal`, or wrong `SHA-256` |
| 4 | **Edge shield (`CRC32` + RAM wipe + `0x3E`)** | `TactrixUsbDriver.java` | Drops corrupted blocks (`0x99`) before CAN transmit, zeroes RAM buffers after sending, and injects `TesterPresent (0x3E 0x80)` every `1.5 s` if the network pauses |
| 5 | **Grace Window (`12 s`) + `SeqID` cache** | `tunnel_hub.py` + `RotpForegroundService.java` | Absorbs brief Wi-Fi drops by reconnecting fast and replaying cached responses without double-writing to the ECU |

---

## 5. Setup and operating procedure

### One-time installation
1. **Install Python dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
2. **Build and register the 32-bit virtual J2534 driver:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File drivers\rotp_j2534_dll\build_dll.ps1
   # Run as Administrator:
   drivers\rotp_j2534_dll\install_rotp_admin.bat
   ```
   Registers `ROTPPhoneJ2534.dll` under `HKLM\SOFTWARE\WOW6432Node\PassThruSupport.04.04` and opens TCP `9254` for `LocalSubnet` (Private profile) only.
3. **Build and install the Android app (`ROTP Cockpit`):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File android-edge\build_apk.ps1
   adb install -r android-edge\ROTP-Cockpit-debug.apk
   ```
   Inside the app, tap **No Sleep** to exempt it from Android battery optimization.

### Running a session
1. **On the Windows PC:** set an optional LAN token (recommended on shared networks) and start the hub:
   ```powershell
   $env:ROTP_AUTH_TOKEN = "your-local-secret"
   python server\tunnel_hub.py
   ```
2. **At the vehicle:**
   - Connect a stabilized battery charger;
   - Turn ignition **`ON`** with engine **`OFF`** (headlights, A/C, and infotainment off);
   - Plug **Tactrix OpenPort 2.0** into the OBD-II port and into the Android phone via **USB-OTG**;
   - Open **ROTP Cockpit**, enter `<PC_LOCAL_IP>:9254`, and connect.
3. **Pre-Flight:** run `.\scripts\run_preflight_check.ps1` (or invoke the AI skill) and verify **`GREEN`**.
4. **Identify and Backup (`Read`):** confirm `HW/SW/Cal` and archive a full `2.0 MB` original backup first.
5. **Write:** review the audit summary (`SHA-256`, `62/62` checksums, Module `[19]`, `Verify&Fix CRC = ON`) and confirm explicitly.
6. **Post-Flash:** switch ignition **`OFF`** for **15 seconds**, turn **`ON`**, confirm the new `CVN` and `0` DTCs, then start the engine and observe idle stability.

---

## 6. Contingency if an error occurs during `Write`

If a write fails **after** `Erasing area 1`:
1. **Do not turn ignition `OFF`.** Keep the ECU powered so the programming session stays alive.
2. **Keep the battery charger connected.**
3. **Do not kill `tunnel_hub.py`** or unplug the Tactrix USB cable while the Grace Window reconnects.
4. Once the tunnel stabilizes, retry `Write` with the verified file or your original `2.0 MB` backup.
5. If OBD communication is lost completely, recover on the bench (*Bench/Boot* mode) using the original `2.0 MB` backup and a GPT-capable interface.
