# Release `v1.4` — ECU Binary (`2.0 MB` PFLASH)

> [!CAUTION]
> **READ BEFORE FLASHING:** This image is intended **exclusively** for ECUs whose Hardware ID, Software Version, and Calibration ID match the table below **100% identically**. Flashing it onto a different ECU can permanently brick the controller.
> **Always take a full `Read` backup of your original ECU before writing.**

---

## Strict Compatibility Matrix

| Field | Required Value (Confirm via `Identification`) |
|---|---|
| **Vehicle / Engine** | Hyundai Azera HG 3.0 V6 (`G6DE` · Naturally Aspirated MPI) |
| **ECU** | Bosch / Kefico `ME(G)17.9.2` (`TC1767`) |
| **Hardware ID** | `17920002` |
| **SW Version** | `GHG-BB0DQSB0C000` |
| **Calibration ID** | `1792ECAA` |
| **Target Fuel** | Brazilian Regular / Additive Gasoline (`E32`, reliable fuel station) |
| **Exact Physical Size** | `2,097,152 bytes` (Full `2.0 MB` `TC1767` PFLASH container) |
| **Checksum Integrity** | `62/62` `sum16` blocks verified + `Verify&Fix CRC` enabled |
| **Tuning Protection** | `TPROT_V10` (requires flash tool with CRC verification support) |

---

## Cryptographic Verification (`SHA-256`)

| File | Size | `SHA-256` |
|---|---:|---|
| `Hyundai_Azera_HG_3.0_V6_ME17.9.2_E32_v1.4_2MB.bin` | `2,097,152 B` | `24096d97debcbe117f50c74960e2806d0f38d239d8daa1b4e502d924f4e2cff2` |

Verify on Windows (PowerShell) before flashing:

```powershell
Get-FileHash -Algorithm SHA256 .\Hyundai_Azera_HG_3.0_V6_ME17.9.2_E32_v1.4_2MB.bin
```

The output hash must match `SHA256SUMS.txt` character for character.

---

## Release Overview

- Focused on efficiency, clean fuel adaptation for Brazilian `E32` gasoline, and knock-free operation under elevated intake temperatures.
- All factory hardware safety protections remain active (knock control, coolant/catalyst thermal protection, automatic transmission torque limits, and mechanical limits).
- Contains zero vehicle-specific or personal data: the `2.0 MB` PFLASH image stores no VIN and no immobilizer keys (those reside in separate EEPROM/DFLASH memory).

---

## Mandatory Pre-Flash Checklist

1. Stabilized automotive battery charger attached (`VBATT >= 12.50 V`, ideal `13.4–13.8 V`).
2. Ignition **`ON`**, engine **`OFF`** (headlights, A/C, and accessories switched off).
3. Full original **`Read` backup** saved and verified beforehand.
4. In **PCMflash**: select **Module `[19]` (`Kia/Hyundai: 1.6L, 2.0L, 3.0L ME17.9.2/ME(D)(G)17.9.8`)** with **`Verify&Fix CRC` CHECKED**.
5. After write completes: turn ignition **`OFF`** for **15 seconds**, turn **`ON`**, verify `Identification` and **`0` DTCs** before starting the engine.

> [!NOTE]
> This repository publishes only the safe reading/writing toolchain and this ready-to-flash binary. No reverse-engineering tools or calibration-creation methods are included.
