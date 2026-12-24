# Hardware and Software Roles Reference

## Physical Hardware

| Equipment | Role | Safety Note |
|---|---|---|
| **Windows PC / Laptop** | Runs AI agent, ROTP Hub, 32-bit J2534 driver, and PCMflash | Use AC power, disable sleep, prefer Ethernet or 5 GHz Wi-Fi |
| **USB License Dongle** | Hardware key licensing PCMflash on Windows | Must remain plugged directly into the PC |
| **Android Phone (USB Host / OTG)** | Vehicle edge bridge (`ROTP Cockpit`): holds USB link, checks `CRC32`, injects `TesterPresent` | Disable battery optimization / Doze for the app |
| **USB-OTG Adapter Cable** | Connects the Android phone to the J2534 interface | Use a tight, reliable connector |
| **Tactrix OpenPort 2.0 (J2534)** | Bridges USB to high-speed CAN (`500 kbps`) / ISO 15765 on OBD-II | Supports OBD flashing (Module `[19]`); no GPT bench pins |
| **Stabilized Battery Charger** | Maintains `>= 12.5 V` (`13.4–13.8 V` ideal) throughout flashing | Mandatory for `Write` |
| **Private Local Wi-Fi / Hotspot** | Connects vehicle edge phone to PC (`p95 <= 15 ms`, `0%` loss) | Use private network + `ROTP_AUTH_TOKEN` |

## Software Stack

| Component | Location | Exact Role |
|---|---|---|
| **AI Agent + `ecu-safe-read-write` Skill** | Windows PC | Runs checks, audits reports, enforces all 4 gates, prevents skipped steps |
| **PCMflash (Module `[19]`)** | Windows PC | Handles ECU *Seed/Key*, sector erase, transfer, and `Verify&Fix CRC` |
| **Win32 Controller (`server/pcmflash_controller.py`)** | Windows PC | Audits `2.0 MB` binary, drives PCMflash controls deterministically, saves screenshots |
| **ROTP Hub v1.1 (`server/tunnel_hub.py`)** | Windows PC | Enforces `READ_ONLY` lock, `12 s` Grace Window, `tunnel_health_cert.json`, and loopback-only `/j2534` |
| **Virtual J2534 DLL (`ROTPPhoneJ2534.dll`)** | Windows PC (32-bit) | Exposes the remote Tactrix as a local SAE J2534-1 adapter to PCMflash |
| **Android Edge App (`android-edge/`)** | Android Phone | Holds USB-OTG awake with screen off, checks `CRC32`, zeroes RAM, sends `0x3E 0x80` keep-alives |
