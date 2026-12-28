# Vehicle Compatibility

This list distinguishes between **field-verified vehicles** (tested end-to-end on real hardware with this toolkit) and **untested vehicles** that share compatible SAE J2534 / OBD-II CAN protocols and may work with the same bridge architecture.

> [!IMPORTANT]
> This repository does **not** ship any ECU binary. Only flash a file whose HW/SW/Cal IDs match your ECU's live `Identification` exactly, and always keep a full original `Read` backup.

---

## 1. Field-Verified (Tested End-to-End)

| Make & Model | Engine | ECU | MCU / Flash Size | Protocol / Tool Module | Verified Operations |
|---|---|---|---|---|---|
| **Hyundai Azera HG** | 3.0 V6 (`G6DE` Lambda II MPI) | Bosch / Kefico `ME(G)17.9.2` | `TC1767` (`2.0 MB` PFLASH, `TPROT_V10`) | OBD-II CAN 500 kbps · PCMflash Module `[19]` + Tactrix OpenPort 2.0 + ROTP v1.1 | `Identification`, Full `Read` (`2.0 MB` Turbo CCP), `Write` (`Verify&Fix CRC`), `Read/Clear DTC`, Post-Flash `CVN` check |

---

## 2. Untested Vehicles That May Work (Same OBD-II J2534 Stack)

The ROTP v1.1 bridge (`Tactrix OpenPort 2.0` -> `Android Edge` -> `ROTP Hub` -> `ROTPPhoneJ2534.dll`) speaks standard **SAE J2534-1 (`CAN` / `ISO 15765` at `500 kbps`)**. In principle, any vehicle supported over OBD-II by `PCMflash` (or another J2534 flasher) using `Tactrix OpenPort 2.0` may work, **although none of the models below have been tested with this repository yet**.

Always confirm exact ECU family, TPROT version, and whether your specific vehicle requires **Virtual Read** or **Bench Mode** before attempting anything.

| Brand Group | Example Models (Untested) | Common OBD-Capable ECU Families | Notes |
|---|---|---|---|
| **Hyundai / Kia** | Santa Fe, Sonata, Elantra, i30, HB20, Tucson, ix35, Veloster, Cadenza, Sorento, Optima, Cerato, Sportage, Soul | Bosch / Kefico `ME17.9.2`, `ME(D)(G)17.9.8`, `ME17.9.11/12/13`, `SIM2K` | Closest architecture to the tested Azera HG; exact PCMflash module varies by ECU (`[19]`, `[30]`, etc.) |
| **Honda / Acura** | Civic, Fit/Jazz, City, HR-V, CR-V, Accord | Keihin, Matsushita, Continental (CAN) | Widely supported over OBD via Tactrix OpenPort 2.0 (`PCMflash` Module `[12]`) |
| **Toyota / Lexus** | Corolla, Hilux, SW4 / Fortuner, RAV4, Camry, Yaris | Denso `Gen1` / `Gen2` / `Gen3` (CAN) | Often write-only over OBD (requires matching Virtual Read stock file before writing) |
| **Mitsubishi** | Lancer, ASX, Outlander, L200 Triton, Pajero Sport | Melco / Denso `MH8xxx` (CAN) | Strong native Tactrix OpenPort 2.0 support (`PCMflash` Modules `[24]` / `[31]`) |
| **Subaru** | Impreza, WRX, Forester, Outback, Legacy | Denso / Hitachi (CAN) | Tactrix OpenPort 2.0 was originally built around Subaru/Mitsubishi CAN protocols |
| **Ford** | Focus, Fiesta, EcoSport, Fusion, Ranger | Continental `EMS2204` / `EMS2211`, Bosch `MED17` (CAN) | Support varies significantly by year and calibration; verify module first |
| **Mazda** | Mazda 2, Mazda 3, Mazda 6, CX-3, CX-5 | Denso / Mitsubishi `SkyActiv-G` (CAN) | Generally OBD-readable/writable via J2534 (`PCMflash` Modules `[8]`–`[11]`) |
| **Nissan / Infiniti** | Sentra, Versa, March, Kicks, Frontier / Navara | Hitachi `SH705x` / `SH725xx` (CAN) | Check exact MCU and checksum support before reading/writing |
| **VW / Audi / Skoda / SEAT** | Golf, Jetta, Polo, Tiguan, A3 (selected years) | Bosch `MED17` / Continental `SIMOS` (OBD Virtual Read) | Many VAG ECUs block full OBD reads or enforce high TPROT; see hardware limits below |

---

## 3. Vehicles / ECUs Outside Tactrix OBD Scope (Require Bench or Boot Hardware)

Do **not** attempt to use `Tactrix OpenPort 2.0` + OBD-only modules on ECUs that require physical bench access:

- **Locked `EDC17` / `MED17` with high TPROT** (for example, many diesel pickups and turbocharged VAG models such as Amarok `EDC17C54` or locked `MED17.5.2`) when full physical Flash + EEPROM backup is needed.
- **Newer Bosch `MG1` / `MD1` controllers** or recovery of an unresponsive ECU after a failed OBD flash.
- Those scenarios require **Bench Mode** (`PCMflash` Module `[71]`) or **Boot Mode** (Module `[53]`) with an interface that generates **`GPT1/GPT2`** signals (such as **Scanmatik SM2 Pro** + dedicated bench harness).

> Note: The forensic binary gate in `server/pcmflash_controller.py` is currently parameterized for `TC1767` `2.0 MB` (`62` `sum16` blocks, `ME(G)17.9.2`) via environment variables (`ROTP_ECU_HW`, `ROTP_ECU_SW`, `ROTP_ECU_CAL`, `ROTP_PCMFLASH_MODULE`). Supporting other ECU families requires adapting the container size and checksum validator for that specific MCU.
