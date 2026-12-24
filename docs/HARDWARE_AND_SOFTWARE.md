# Hardware and Software Guide

This guide breaks down every physical piece of equipment and software component involved in AI-assisted ECU reading and writing, explaining what each part does in straightforward terms.

---

## Physical connection topology

```mermaid
graph TB
    A["Wall Outlet"] --> B["Stabilized Battery Charger<br/>(13.4 V to 13.8 V)"]
    B --> C["Vehicle Battery"]
    C -. "Steady power" .-> D["Engine ECU"]
    D <-->|"CAN High / Low (500 kbps)"| E["OBD-II Port"]
    E <--> F["Tactrix OpenPort 2.0<br/>(J2534 Interface)"]
    F <-->|"USB Cable + OTG Adapter"| G["Android Phone<br/>(ROTP Cockpit App)"]
    G <-->|"Private Local Wi-Fi (5 GHz)"| H["Windows PC / Laptop<br/>(Hub + J2534 DLL + PCMflash + AI Agent)"]
    I["USB License Dongle"] --> H
```

---

## 1. Physical hardware

### Windows PC or Laptop
- **What it does:** acts as the control station running the **ROTP Hub**, the **32-bit Virtual J2534 Driver**, **PCMflash**, and the **AI Agent**.
- **Why Windows:** the SAE J2534-1 standard (`PassThruSupport.04.04`) and `PCMflash` rely on native 32-bit Windows libraries.
- **Practical tip:** keep the PC plugged into AC power with sleep/hibernation disabled and connected to a stable 5 GHz Wi-Fi or Ethernet link.

### USB License Dongle
- **What it does:** physical USB security key plugged into the Windows PC that licenses `PCMflash` modules (such as Module `[19]` for OBD read/write).
- **Automated check:** the pre-flight check verifies via Windows PnP that the dongle is present and healthy before issuing a `GREEN` gate.

### Tactrix OpenPort 2.0 (SAE J2534 Interface)
- **What it does:** hardware translator between USB and the vehicle's high-speed electronic bus (**CAN 2.0B at `500 kbps`** and **ISO 15765 / ISO-TP** on OBD-II pins 6 and 14).
- **Why a cheap Bluetooth ELM327 will not work:** generic ELM327 dongles are meant for slow diagnostic polling and cannot handle SAE J2534 flashing or high-speed multi-frame transfers safely.
- **Live voltage sensing:** reads real battery voltage from OBD-II pin 16 (`READ_VBATT`), allowing the hub to block writes if voltage drops.
- **Scope limit:** Tactrix OpenPort 2.0 supports **OBD-II flashing** (e.g., Module `[19]`). It does not provide `GPT1/GPT2` signals required for bench-mode recovery.

### Android Phone + USB-OTG Cable
- **What it does:** sits inside the vehicle connected directly to the Tactrix via Android USB Host (OTG) — no root access needed.
- **Why it helps:** removes the need to bring a desktop PC to the garage or run long USB cables, while acting as an edge safety guard that verifies `CRC32` on every flash block, zeroes RAM buffers immediately after transmission, and sends `TesterPresent (0x3E 0x80)` keep-alives if Wi-Fi briefly stalls.
- **Practical tip:** use a snug, reliable OTG adapter and disable Android battery optimization for the app so the OS never puts Wi-Fi to sleep.

### Stabilized Automotive Battery Charger / Power Supply
- **What it does:** holds battery voltage steady while the ignition stays `ON` with the engine `OFF`.
- **Why it is mandatory for writes:** modules, pumps, and interior electronics draw continuous current with ignition on. Dropping below `~11.8 V` mid-write can corrupt flash memory and lock the ECU.
- **Target range:** `>= 12.50 V` minimum (`13.4–13.8 V` stabilized supply recommended).

### Private Local Wi-Fi Network
- **What it does:** links the Android edge device in the car to the Windows PC on TCP port `9254`.
- **Gate requirement:** `0%` packet loss across 100 pings, `p95 RTT <= 15 ms`, and `jitter <= 5 ms`.

---

## 2. Software stack

```mermaid
flowchart TB
    L1["1. AI Agent + Skill (ecu-safe-read-write)<br/>Enforces checklist, audits all 4 gates, requires human approval"]
    L2["2. Win32 Controller (server/pcmflash_controller.py)<br/>Audits 2.0 MB binary / 62 checksums / SHA-256 and drives PCMflash"]
    L3["3. PCMflash (Module 19)<br/>Handles ECU Seed/Key security, block transfer, and Verify&Fix CRC"]
    L4["4. Virtual J2534 Driver (ROTPPhoneJ2534.dll)<br/>Forwards 32-bit SAE J2534 C calls to local loopback (127.0.0.1:9254)"]
    L5["5. ROTP Hub v1.1 (server/tunnel_hub.py)<br/>Maintains READ_ONLY lock, LAN auth token, Pre-Flight, and 12s Grace Window"]
    L6["6. Android Edge App (android-edge/)<br/>Speaks USB-OTG to Tactrix, checks CRC32, zeroes RAM, injects 0x3E keep-alives"]

    L1 --> L2 --> L3 --> L4 --> L5 --> L6
```

| Layer | Component | Runs on | Responsibility |
|---|---|---|---|
| **1. AI Agent + Skill** | `.agents/skills/ecu-safe-read-write/SKILL.md` | PC | Follows the fixed operational runbook, inspects reports, and blocks progression if any check fails |
| **2. Win32 Controller** | `server/pcmflash_controller.py` | PC (Python) | Audits file size (`2.0 MB`), `62/62` checksums, `SW/Cal`, and `SHA-256`; selects `Verify&Fix CRC` and captures window screenshots |
| **3. PCMflash** | External software (Module `[19]`) | PC (Windows) | Performs official ECU authentication (*Seed/Key*), sector erase, transfer, and CRC verification |
| **4. Virtual J2534 Driver** | `drivers/rotp_j2534_dll/` | PC (32-bit) | Registers in Windows as a standard J2534 interface and forwards calls over loopback HTTP (`127.0.0.1:9254`) |
| **5. ROTP Hub v1.1** | `server/tunnel_hub.py` | PC (FastAPI) | Boots locked in `READ_ONLY`, restricts `/j2534` to `127.0.0.1`, supports `ROTP_AUTH_TOKEN`, and absorbs brief Wi-Fi drops up to `12 s` |
| **6. Android Edge App** | `android-edge/` (Java) | Phone | Native CDC-ACM USB driver for Tactrix, atomic `CRC32` shield, RAM zeroization, and autonomous `TesterPresent` |
| **7. Post-Flash Monitor** | `RoadTestLogger.java` (in app) | Phone | Runs offline over USB-OTG after flashing to monitor DTCs, battery voltage, and temperatures |

---

## Can I skip the phone and plug Tactrix directly into my laptop?

Yes. If your laptop reaches the vehicle directly, plug the **Tactrix OpenPort 2.0** straight into a Windows USB port with the official Tactrix J2534 driver. The AI Skill, forensic `2.0 MB` binary audit, and deterministic `PCMflash` controller still work identically. The Android ROTP bridge is there when your workstation is away from the garage or when you want live status and controls from the driver's seat.
