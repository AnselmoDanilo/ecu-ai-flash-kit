# ecu-ai-flash-kit

Tools, resilient bridge protocol (`ROTP v1.1`), documentation, and an AI agent skill for **OBD-II ECU backup reading (`Read`) and writing (`Write`)** with automated safety checks.

This repository covers only the **communication, integrity verification, and flashing workflow**, along with the ready-to-flash `v1.4` release binary for a matching ECU. It intentionally excludes any reverse-engineering or map-creation material.

---

## How it works (plain English)

An ECU (Engine Control Unit) is the computer that runs the engine. Inside it sits flash memory storing the vehicle's firmware and calibration data. This toolkit handles two operations:

1. **Read (`Backup`):** pull an exact copy of what is currently inside the ECU before making any changes.
2. **Write (`Flash`):** send a verified binary back into the ECU after passing automated safety gates.

Where does the AI agent fit in? Instead of flashing by hand and risking a missed step, the agent follows a fixed runbook (the included *Skill*). Before anything can be written, the software checks file size, internal checksums, `SHA-256`, network latency, and battery voltage. The bridge starts locked in **`READ_ONLY`** mode by default and only unlocks after every check passes and a human explicitly confirms.

---

## System overview

```mermaid
flowchart LR
    subgraph CAR["Inside the vehicle"]
        BAT["Battery + Stabilized Charger<br/>(minimum 12.5 V)"]
        ECU["Engine ECU"]
        OBD["OBD-II Port"]
        TAC["Tactrix OpenPort 2.0<br/>(USB <-> CAN 500 kbps)"]
        CEL["Android Phone<br/>(ROTP Cockpit + OTG Cable)"]
        BAT -. "Stable power" .-> ECU
        ECU <-->|"CAN 500 kbps"| OBD
        OBD <--> TAC
        TAC <-->|"USB-OTG"| CEL
    end

    subgraph NET["Private local Wi-Fi"]
        WIFI["ROTP v1.1 Tunnel<br/>CRC32 + 12s Grace Window + Token"]
    end

    subgraph PC["Windows workstation"]
        HUB["ROTP Hub (port 9254)<br/>READ_ONLY Lock + Pre-Flight"]
        DLL["Virtual J2534 Driver (32-bit)<br/>ROTPPhoneJ2534.dll"]
        PCM["PCMflash + USB License Dongle"]
        AI["AI Agent + Skill<br/>Audits gates and guides workflow"]
        HUB <-->|"127.0.0.1 only"| DLL
        DLL <--> PCM
        AI -->|"Pre-Flight / Commands"| HUB
        AI -->|"Logs and verification"| PCM
    end

    CEL <-->|"WebSocket"| WIFI
    WIFI <--> HUB
```

---

## Safety gate flow before writing

Before a write is permitted, the hub runs a 100-ping network test, reads real battery voltage on OBD-II pin 16, verifies local Windows drivers, and audits the `.bin` file.

```mermaid
flowchart TD
    START(["Start"]) --> CHECK["Automated Pre-Flight<br/>100 pings, battery voltage, USB, license dongle, J2534 driver"]
    CHECK --> GATE{"Gate Status"}
    GATE -->|"RED<br/>Packet loss > 0% or VBATT < 12.1 V"| STOP1["Blocked<br/>Fix Wi-Fi or battery charger"]
    GATE -->|"YELLOW<br/>VBATT < 12.5 V or p95 > 15 ms"| READONLY["Read / Diagnostics Only<br/>Write remains locked"]
    GATE -->|"GREEN<br/>0% loss, p95 <= 15 ms, stable VBATT"| AUDIT["Binary Forensic Audit<br/>Exact 2.0 MB, 62/62 checksums, SHA-256"]
    AUDIT -->|"Failed"| STOP2["File rejected before PCMflash opens it"]
    AUDIT -->|"Passed"| HUMAN{"Manual Confirmation<br/>Did the operator approve?"}
    HUMAN -->|"No"| CANCEL["Stay locked in READ_ONLY"]
    HUMAN -->|"Yes"| FLASH["Unlock -> PCMflash Write -> Auto-relock READ_ONLY"]
    FLASH --> POST["Post-Flash Check<br/>Ignition OFF 15s -> ON -> Verify ID/CVN and 0 DTCs"]
    POST --> DONE(["Complete"])

    style STOP1 fill:#7f1d1d,color:#ffffff,stroke:#ef4444
    style STOP2 fill:#7f1d1d,color:#ffffff,stroke:#ef4444
    style READONLY fill:#78350f,color:#ffffff,stroke:#f59e0b
    style FLASH fill:#14532d,color:#ffffff,stroke:#22c55e
    style DONE fill:#14532d,color:#ffffff,stroke:#22c55e
```

---

## Hardware and software at a glance

For full explanations of each component and why it is required, see [docs/HARDWARE_AND_SOFTWARE.md](./docs/HARDWARE_AND_SOFTWARE.md).

### Physical hardware

| Component | Role |
|---|---|
| **Windows PC / Laptop** | Runs the ROTP Hub, 32-bit virtual J2534 driver, PCMflash, and the AI agent |
| **USB License Dongle** | Hardware key that authorizes PCMflash on Windows |
| **Tactrix OpenPort 2.0** | SAE J2534 interface translating USB to high-speed CAN (`500 kbps`) on the OBD-II port |
| **Android Phone + USB-OTG Cable** | Sits in the car wired to the Tactrix, bridges over Wi-Fi, validates `CRC32`, and protects the session |
| **Stabilized Battery Charger** | Holds vehicle voltage steady (`>= 12.5 V`, ideal `13.4–13.8 V`) during flashing |
| **Private Local Wi-Fi** | Connects the phone inside the vehicle to the PC without running long USB cables |

### Software components

| Component | Runs on | Role |
|---|---|---|
| **Skill `ecu-safe-read-write`** | AI Agent | Enforces the read/audit/confirm/write checklist so steps cannot be skipped |
| **PCMflash (Module 19)** | Windows | Handles ECU security access (*Seed/Key*), flashing, and `Verify&Fix CRC` |
| **`server/pcmflash_controller.py`** | Windows (Python) | Audits `2.0 MB` binaries (`62/62` checksums, `SHA-256`) and drives PCMflash deterministically via Win32 |
| **`server/tunnel_hub.py`** | Windows (Python) | Local hub: enforces `READ_ONLY` interlock, Pre-Flight gating, optional LAN token, and `12 s` Grace Window |
| **`drivers/rotp_j2534_dll/`** | Windows (32-bit) | Virtual J2534 DLL that exposes the remote Tactrix to PCMflash as a local adapter |
| **`android-edge/` (`ROTP Cockpit`)** | Android | Keeps USB-OTG and Wi-Fi alive with screen off, checks `CRC32`, zeroes RAM buffers, and sends `0x3E 0x80` keep-alives |

---

## Repository map

| Path | Description |
|---|---|
| [`docs/HARDWARE_AND_SOFTWARE.md`](./docs/HARDWARE_AND_SOFTWARE.md) | Visual guide explaining each physical tool and software layer |
| [`docs/DETAILED_ARCHITECTURE_GUIDE.md`](./docs/DETAILED_ARCHITECTURE_GUIDE.md) | Deep-dive technical walkthrough of all 6 layers, protocols (`CAN`, `ISO-TP`, `CCP`, `UDS`, `J2534`, `ROTP`), and recovery procedures |
| [`docs/COMPATIBLE_VEHICLES.md`](./docs/COMPATIBLE_VEHICLES.md) | Field-verified vehicles, untested vehicles that may work over J2534 OBD, and hardware limits |
| [`docs/PROTOCOL_SPEC_ROTP_V1.md`](./docs/PROTOCOL_SPEC_ROTP_V1.md) | Binary framing, opcodes, and safety specification for ROTP v1.1 |
| [`.agents/skills/ecu-safe-read-write/SKILL.md`](./.agents/skills/ecu-safe-read-write/SKILL.md) | Ready-to-use agent skill for safe ECU read/write workflows |
| [`releases/v1.4/`](./releases/v1.4/README.md) | Ready-to-flash `v1.4` binary (`2.0 MB`), strict ECU compatibility table, and `SHA256SUMS.txt` |
| [`SECURITY_AUDIT.md`](./SECURITY_AUDIT.md) | 12-point public-release security checklist and verification results |

---

## Vehicle compatibility summary

- **Field-verified (tested end-to-end):** Hyundai Azera HG 3.0 V6 (`G6DE` · Bosch/Kefico `ME(G)17.9.2` · `TC1767` `2.0 MB` · PCMflash Module `[19]`).
- **Untested, potentially compatible over OBD J2534:** selected Hyundai/Kia (`ME17.9.x`, `SIM2K`), Honda/Acura (Keihin), Toyota/Lexus (Denso CAN), Mitsubishi (`MH8xxx`), Subaru (Denso/Hitachi), Ford (`EMS22xx`/`MED17`), Mazda (`SkyActiv-G`), Nissan/Infiniti (Hitachi), and OBD-capable VW/Audi (`MED17`/`SIMOS`).
- **Not supported by Tactrix OBD:** ECUs requiring `GPT1/GPT2` bench signals or boot recovery (e.g., locked `EDC17`/`MED17`/`MD1`/`MG1`), which require a dedicated bench adapter such as Scanmatik SM2 Pro.

See [docs/COMPATIBLE_VEHICLES.md](./docs/COMPATIBLE_VEHICLES.md) for full details and caveats.

---

## Try it locally without a car (virtual simulator)

You can run the full test suite on a Windows or Linux machine with no vehicle or cables connected:

```powershell
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Run the 14-point security hardening regression suite (B-01..B-14)
python tests\test_security_hardening.py

# 3. Run resilience & safety tests (READ_ONLY lock, CRC32 shield, 1.6s Wi-Fi drop recovery, 2.0 MB vs 1.5 MB gate)
python tests\test_rotp_v11_resilience.py

# 4. Run full 8-stage end-to-end workflow against the virtual ECU
python tests\test_full_remap_workflow.py

# 5. Run the 12-point repository privacy, scope & binary integrity audit
python scripts\security_audit.py
```

---

> [!WARNING]
> **Disclaimer:** Reprogramming an automotive ECU carries a real risk of bricking the module if power drops, if an incompatible file is flashed, or if communication is interrupted mid-write. Always read and store a full original backup before writing anything, and keep a stabilized battery charger attached. See [LICENSE](./LICENSE).
