# Deterministic Pre-Flight Safety Gates

Exact criteria evaluated by `server/tunnel_hub.py` and `server/pcmflash_controller.py` before permitting an ECU write.

## Gate 1 — Tunnel Health Certificate (`logs/tunnel_health_cert.json`)

| Status | Requirements | Permitted Operations |
|---|---|---|
| **`GREEN`** | WebSocket live + Tactrix USB open + `0%` loss over 100 pings + `p95 RTT <= 15 ms` + `jitter <= 5 ms` + `VBATT >= 12.50 V` (yellow warning `< 12.25 V`) + USB license dongle OK + J2534 driver registered | Identify, Read, DTC, and **Write** |
| **`SIM_GREEN`** | Virtual ECU simulator active + `0%` loss | Risk-free end-to-end simulation |
| **`YELLOW`** | `VBATT` `12.10–12.49 V`, or `p95 RTT` `15–35 ms`, or `jitter > 5 ms`, or stale Pre-Flight (`> 5 min`), or missing dongle/driver | **Read / Diagnostics only** (`Write` blocked) |
| **`RED`** | Packet loss `> 0%`, `p95 RTT > 35 ms`, `VBATT < 12.10 V`, USB closed, or WebSocket offline | **All operations blocked** |

## Gate 2 — Windows Host Readiness
- `PCMflash` executable located.
- USB license dongle detected with Windows status `OK`.
- 32-bit `ROTPPhoneJ2534.dll` registered in `HKLM\SOFTWARE\WOW6432Node\PassThruSupport.04.04`.
- Windows Firewall TCP `9254` rule scoped strictly to `LocalSubnet` (Private profile).
- `/j2534` RPC endpoint bound strictly to loopback (`127.0.0.1` / `::1`).

## Gate 3 — Binary Forensic Audit (`.bin`)
- Physical size matches MCU flash size (`2,097,152 bytes` = `2.0 MB` for `TC1767`). Trimmed `1.5 MB` images are hard-rejected.
- `62/62` valid `sum16` checksum blocks.
- Intact signature regions and upper bank (`0x180000..0x1FFFFF`).
- Matching `SW Version` and `Calibration` identifiers.
- Exact `SHA-256` match prior to loading into PCMflash.

## Gate 4 — Human-in-the-Loop Confirmation
- `write_armed` defaults to `False` on startup and resets to `False` inside `finally`.
- Real writes require `human_confirmed == true` after reviewing:
  1. Target binary and `SHA-256`;
  2. Module `[19]` selected and `Verify&Fix CRC = ON`;
  3. Stabilized battery charger connected;
  4. Ignition `ON` with engine `OFF`.
