# ROTP / RJ2534 v1.1 Protocol Specification
**(Remote OBD Tunnel Protocol — Edge USB-OTG / WebSerial to SAE J2534-1 Bridge)**

## 1. Overview
**ROTP v1.1** defines a resilient bridge over a local network (or encrypted tunnel) between:
1. **Host Workstation (Windows):** runs diagnostic/flashing tools (`PCMflash`) with a physical license dongle through a 32-bit virtual **SAE J2534-1 (`04.04`)** library (`ROTPPhoneJ2534.dll`).
2. **Vehicle Edge Node:** an Android smartphone (`ROTP Cockpit` via USB Host CDC-ACM) or a **WebSerial**-capable browser wired directly to a **Tactrix OpenPort 2.0** interface on the vehicle's OBD-II port.

---

## 2. Five-layer topology

```text
[HOST WORKSTATION (WINDOWS)]
  Flashing Software (PCMflash + USB License Dongle)
        |
        v  32-bit SAE J2534-1 C API (PassThruOpen / Connect / ReadMsgs / WriteMsgs / Ioctl)
  Virtual J2534 DLL (ROTPPhoneJ2534.dll -> ROTPBridgeCore.dll)
        |
        v  Loopback HTTP IPC (127.0.0.1:9254 ONLY / TCP_NODELAY)
[RESILIENT HUB SERVER (server/tunnel_hub.py - Port 9254)]
   - Default READ_ONLY interlock (write_armed=False)
   - Grace Window (12 s) + Idempotent SeqID deduplication
   - Optional LAN auth via ROTP_AUTH_TOKEN (Bearer / X-ROTP-Token)
        |
        v  Multiplexed WebSocket (ws:// on private LAN or wss:// over TLS tunnel)
[VEHICLE EDGE NODE (Android ROTP Cockpit or Browser WebSerial)]
   - Atomic CRC32 validation on flash blocks + RAM zeroization
   - Autonomous UDS TesterPresent (0x3E 0x80) keep-alive against network jitter
   - Local USB CCP Batch Pre-Fetch (ccp_read_chunk, < 1 ms/frame)
   - 64-entry LRU SeqID reply cache (anti-replay)
        |
        v  USB-OTG CDC-ACM / WebSerial @ 115200 bps (Tactrix "at*" / "ar*" stream)
[TACTRIX OPENPORT 2.0 HARDWARE]
        |
        v  High-Speed CAN 2.0B (ISO 11898 / ISO 15765 @ 500 kbps - OBD-II Pins 6 & 14)
[VEHICLE ECU]
```

---

## 3. Binary frame format (`ROTPFrame`)

A fixed **16-byte header** followed by the variable payload and a trailing **4-byte IEEE 802.3 CRC32**:

| Offset | Field | Size | Type | Description |
| :--- | :--- | :---: | :---: | :--- |
| `0x00` | `magic` | 2 B | `uint8[2]` | Fixed signature `0x52 0x4F` (`"RO"`) |
| `0x02` | `version` | 1 B | `uint8` | Protocol version (`0x01`) |
| `0x03` | `flags` | 1 B | `uint8` | Bit 0: `ACK_REQ`, Bit 1: `IS_REPLY`, Bit 2: `ATOMIC_FLASH_BLOCK`, Bit 3: `ZEROIZE_RAM` |
| `0x04` | `opcode` | 2 B | `uint16 LE` | J2534 operation or edge acceleration macro |
| `0x06` | `channel_id` | 2 B | `uint16 LE` | SAE J2534 channel (`5` = Raw CAN, `6` = ISO15765) |
| `0x08` | `seq_id` | 4 B | `uint32 LE` | Monotonic ID for correlation and anti-replay deduplication |
| `0x0C` | `payload_len` | 4 B | `uint32 LE` | Payload byte length (`0` to `65535`) |
| `0x10` | `payload` | `N` B | `bytes` | Message body (UTF-8 JSON or raw binary) |
| `0x10+N` | `crc32` | 4 B | `uint32 LE` | CRC32 computed over `header (16B) + payload (NB)` |

---

## 4. Opcodes

### 4.1. Session & Pre-Flight telemetry (`0x0001..0x000F`)
* `0x0001` (`OP_HELLO`): initial capability handshake and `session_code`.
* `0x0002` (`OP_PING` / `OP_PONG`): active RTT (`ms`), jitter, and packet-loss sweep.
* `0x0003` (`OP_TELEMETRY`): periodic edge telemetry (`vbatt_mv` on OBD-II pin 16, USB status, `fw_version`, CRC32 and keep-alive counters).

### 4.2. SAE J2534-1 primitives (`0x0101..0x010B`)
* `0x0101` (`OP_OPEN`): initializes the Tactrix interface (`atz`, `ata`, `ati`).
* `0x0102` (`OP_CLOSE`): closes active CAN channels and ends the logical session.
* `0x0103` (`OP_CONNECT`): opens `CH_ISO15765 (6)` and/or `CH_CAN (5)` at the requested bitrate (e.g. `500000` bps).
* `0x0104` (`OP_DISCONNECT`): closes active channels.
* `0x0105` (`OP_START_FILTER`): installs `FLOW_CONTROL_FILTER` (`ISO15765_FRAME_PAD = 0x40`) or `PASS_FILTER`.
* `0x0106` (`OP_STOP_FILTER`): removes a message filter.
* `0x0107` (`OP_WRITE_MSGS`): transmits CAN / ISO-TP frames (guarded by `READ_ONLY` interlock and `CRC32`).
* `0x0108` (`OP_READ_MSGS`): drains received frames from the edge queue.
* `0x0109` (`OP_IOCTL`): handles `READ_VBATT (0x03)`, `SET_CONFIG (0x02)`, `CLEAR_TX_BUFFER (0x07)`, `CLEAR_RX_BUFFER (0x08)`.
* `0x010A` (`OP_VERSION`): returns `fw`, `dll`, and `api` strings.

### 4.3. Edge acceleration & safety macros (`0x0201..0x0203`)
* `0x0201` (`OP_CCP_READ_CHUNK`): batches up to `500` `CCP UPLOAD (0x04)` frames (`2,500 bytes`) locally over USB at the vehicle edge in a single network RTT.
* `0x0202` (`OP_ATOMIC_FLASH_WRITE`): validates `CRC32` over the full block in RAM prior to CAN transmission; rejects corruption with `ERR_CRC_MISMATCH (0x99)` and zeroes RAM immediately after transmission.
* `0x0203` (`OP_KEEPALIVE_CONFIG`): runs an autonomous edge watchdog transmitting `TesterPresent` (`0x02 0x3E 0x80 0x00 0x00 0x00 0x00 0x00`) during `0x10 0x02` / `0x10 0x03` sessions to prevent `S3_Server` timeouts across brief network pauses.
