---
name: ecu-safe-read-write
description: >-
  Guides an AI agent through safe, deterministic ECU Identification, Backup Reading (Read),
  DTC inspection, and Human-Confirmed Writing (Write) using the ROTP v1.1 remote/local
  J2534 tunnel and PCMflash. Enforces strict Pre-Flash Safety Gates (VBATT, 0% packet loss,
  exact 2.0 MB TC1767 image audit, 62/62 checksums, SHA-256 verification, Verify&Fix CRC ON,
  and mandatory human confirmation) plus post-flash validation and recovery contingencies.
  Use this skill whenever the user asks to connect to an ECU, verify tunnel readiness,
  read a backup, or safely flash a verified binary.
---

# ECU Safe Read & Write Skill (`ROTP v1.1` + `PCMflash`)

Operational runbook for an AI agent supervising **Identification, Backup Reading (`Read`), DTC inspection, and Flashing (`Write`)** on an automotive ECU (reference target: Bosch/Kefico `ME(G)17.9.2` · `TC1767`) using the resilient **ROTP v1.1** bridge and deterministic **`PCMflash`** controller.

> **Strict scope:** this skill governs communication, binary integrity auditing, safety gates, and post-flash verification only. It does not author or modify calibration maps.

---

## Non-Negotiable Safety Rules

1. **Immutable original backup first:** never run `Write` without confirming a complete `2.0 MB` original ECU backup exists on disk with a verified `SHA-256`.
2. **Default `READ_ONLY` interlock:** `server/tunnel_hub.py` boots with `write_armed = False`, blocking destructive UDS services (`0x10 0x02`, `0x31 FF00`, `0x34`, `0x36`, `0x37`) until all safety gates pass (`GREEN`).
3. **Mandatory Human-in-the-Loop confirmation:** the AI must **never** arm or initiate `Write` autonomously. Explicit human confirmation is required after reviewing file path, `SHA-256`, `VBATT`, charger status, and ignition state (`ON / Engine OFF`).
4. **Active flash protection (`flash_active == true`):** **NEVER** restart `tunnel_hub.py`, unplug USB/OBD, or switch ignition `OFF` while a write is in progress.

---

## Step-by-Step Procedure

### Step 1 — Verify Host Environment & Start ROTP Hub
1. Review hardware and software roles in [hardware-software-roles.md](./references/hardware-software-roles.md).
2. On the Windows workstation, verify:
   - **PCMflash** installed (`PCMFLASH_EXE` or `C:\Program Files (x86)\PCMflash\pcmflash.exe`);
   - **USB license dongle** attached;
   - **32-bit Virtual J2534 Driver** (`ROTPPhoneJ2534.dll`) built (`drivers/rotp_j2534_dll/build_dll.ps1`) and registered (`install_rotp_admin.bat`).
3. Set an optional LAN token (recommended on shared Wi-Fi) and start the hub:
   ```powershell
   $env:ROTP_AUTH_TOKEN = "your-local-secret"
   python server\tunnel_hub.py
   ```
4. On the Android phone wired via USB-OTG to **Tactrix OpenPort 2.0** and the vehicle's **OBD-II** port (Ignition `ON`, Engine `OFF`), connect **ROTP Cockpit** to the PC's local IP on port `9254`.

---

### Step 2 — Run Pre-Flight Audit (4 Mandatory Gates)
Consult exact thresholds in [preflight-gates.md](./references/preflight-gates.md) and run:

```powershell
.\scripts\run_preflight_check.ps1
```

Or query the local control plane directly:
- `POST http://127.0.0.1:9254/api/preflight` (`{"pings": 100}`)
- `GET http://127.0.0.1:9254/api/health` -> inspect `logs/tunnel_health_cert.json`

**Gate criteria:**
- **Identify / Read / DTC:** `ws_connected = true`, `usb_open = true`, `gate_status` in `GREEN`, `YELLOW`, or `SIM_GREEN`.
- **Real ECU `Write`:** strictly requires **`gate_status == "GREEN"`** (`0%` packet loss, `p95 RTT <= 15 ms`, `jitter <= 5 ms`, **`VBATT >= 12.50 V`** with charger connected, license dongle OK, J2534 driver registered).

---

### Step 3 — Identify ECU & Read Backup (`Read`)
1. Execute **`Identification`** (`POST /api/control/command` with `{"action": "identify"}`):
   - Confirm exact match of **Hardware**, **ECU**, **SW Version**, and **Calibration** against the target release.
   - Record the current **`CVN`** before making changes.
2. Execute **`Read`** (`{"action": "read_backup"}`) if no original backup exists yet:
   - Verify exact `2,097,152 bytes` (`TC1767`) and record its `SHA-256`.

---

### Step 4 — Forensic Binary Audit Before Writing
Run the host/binary inventory audit:

```powershell
python server\pcmflash_controller.py
```

Confirm every check passes:
- [ ] Exact physical size **`2,097,152 bytes`** (`2.0 MB` — reject any trimmed `1.5 MB` dump);
- [ ] **`62/62` valid `sum16` checksum blocks**;
- [ ] Intact signature regions and upper PFLASH bank (no artificial `0x00`/`0xFF` fill);
- [ ] `SW Version` and `Calibration` match the live `Identification` readout;
- [ ] `SHA-256` matches the expected hash supplied with the target file (no binaries are shipped in this repository).

---

### Step 5 — Human Confirmation & Controlled Write
1. Present a concise pre-write summary to the operator:
   - Filename + `SHA-256`
   - Confirmed vehicle `Hardware / SW / Calibration`
   - PCMflash Module `[19]` + **`Verify&Fix CRC = ON`**
   - Pre-Flight metrics (`GREEN`, `p95 RTT`, `0%` loss, `VBATT`)
   - Physical check: stabilized charger attached, ignition `ON`, engine `OFF`, accessories off.
2. **Request out-of-band human write approval (AI cannot self-approve):**
   - Call `POST /api/request-write-approval` with `{"bin_id": "<audited_bin_id>", "expected_sha256": "<exact_sha256>"}`.
   - The Hub validates Gate `GREEN` (fresh fail-closed `READ_VBATT`), a verified original backup in `backups/`, and live physical ECU `SW/Cal` match, then sends a 60-second challenge (`challenge_id` + 6-digit `operator_code`) out-of-band to the physical Android screen and local Hub console (never in the HTTP response).
3. **Wait for the human operator to approve out-of-band:**
   - Either the operator taps **Approve** directly on the physical Android device (which dispatches `write_map` automatically), OR the operator reads the 6-digit `operator_code` from the phone/console and exchanges it via `POST /api/approve-write` (`{"challenge_id": "...", "operator_code": "..."}`) for a single-use `approval_token`.
4. Only with that single-use `approval_token`, invoke `POST /api/control/command`:
   ```json
   {
     "action": "write_map",
     "bin_id": "<audited_bin_id>",
     "expected_sha256": "<exact_sha256>",
     "approval_token": "<single_use_oob_approval_token>"
   }
   ```
5. Monitor phase progression:
   `Erasing area 1` -> `Transfering area 1` -> `Verification` -> `Validation` -> `Completion` -> **`Completed successfully`**.
6. Confirm the interlock automatically returned to **`write_armed = False` (`READ_ONLY`)**.

---

### Step 6 — Mandatory Post-Flash Verification
1. Instruct the operator: switch ignition **`OFF` for 15 full seconds**, then back **`ON` (engine still off)**.
2. Run **`Identification`** and **`Read DTC`**:
   - Confirm clean ECU response and updated `CVN`;
   - Confirm **`0` active/pending DTCs** (clear transient comm codes if any and re-read).
3. On first start, verify stable idle, charging voltage (`~13.8–14.4 V`), and `MIL OFF`.

---

## Recovery Contingency if `Write` Fails

If an error occurs after `Erasing area 1`:
1. **DO NOT TURN IGNITION OFF.** Keeping power on preserves the active programming session.
2. Keep the battery charger connected.
3. Wait for the tunnel to recover (the `12 s` Grace Window + edge `TesterPresent 0x3E 0x80` absorb short drops automatically) and retry `Write` with the verified file or the original `2.0 MB` backup.
4. Worst-case fallback (ECU stops answering over OBD): recover on the bench (*Bench/Boot*) using the original `2.0 MB` backup and a GPT-capable interface.
