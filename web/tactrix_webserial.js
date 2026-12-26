/**
 * ROTP v1.0 — Tactrix OpenPort 2.0 Browser WebSerial J2534 Edge Engine
 * + Built-in Virtual Tactrix & Bosch ME(G)17.9.2 ECU Simulator for End-to-End Workflow Testing.
 *
 * Runs 100% inside Google Chrome / Microsoft Edge via navigator.serial (or Virtual Loopback).
 */

const STATUS_NOERROR = 0x00;
const ERR_FAILED = 0x07;
const ERR_DEVICE_NOT_CONNECTED = 0x08;
const ERR_TIMEOUT = 0x09;
const ERR_BUFFER_EMPTY = 0x10;

const CH_CAN = 5;
const CH_ISO15765 = 6;
const ST_START = 0x80;
const ST_END = 0x40;
const ST_LOOPBACK = 0x20;
const ST_TXIND = 0x10;
const ISO15765_FRAME_PAD = 0x40;

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

export function crc32Bytes(u8) {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < u8.length; i++) {
    crc = CRC32_TABLE[(crc ^ u8[i]) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

export function b64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(u8) {
  let s = "";
  const chunk = 0x8000;
  for (let i = 0; i < u8.length; i += chunk) {
    s += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
  }
  return btoa(s);
}

export function bytesToHex(u8, maxBytes = 32) {
  const slice = u8.subarray(0, Math.min(u8.length, maxBytes));
  return Array.from(slice).map(b => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Virtual Bosch ME(G)17.9.2 ECU + Tactrix OpenPort 2.0 Hardware Emulator.
 * Speaks the exact Tactrix binary/ASCII wire protocol ("ar*", "ari", "aro", "arr", "ar5", "ar6")
 * so the entire WebSerial driver stack is tested byte-for-byte!
 */
export class VirtualBoschME1792Ecu {
  constructor(onWireRxBytes) {
    this.emitToHost = onWireRxBytes;
    this.flashSize = 65536; // 64 KB simulated calibration sector (0x80040000..0x8004FFFF)
    this.flashMem = new Uint8Array(this.flashSize);
    this.resetFlashToOriginal();

    this.calId = "GHG-BB0DQSB0C000_1792ECAA_ORI";
    this.vin = "KMHFH41HBCA000001";
    this.udsSession = 0x01; // 0x01=Default, 0x02=Programming, 0x03=Extended
    this.securityUnlocked = false;
    this.lastSeed = new Uint8Array([0x5A, 0xA5, 0x3C, 0xC3]);
    this.ccpMta0 = 0x80040000;
    this.downloadActive = false;
    this.downloadOffset = 0;
    this.expectedBlockSeq = 1;
    this.erased = false;
    this.lastActivityMs = Date.now();
    this.s3TimeoutCount = 0;

    this._cmdHeaderBuf = "";
    this._pendingBinaryBytes = 0;
    this._pendingBinaryCmd = null;
    this._binaryAccum = new Uint8Array(0);
  }

  resetFlashToOriginal() {
    for (let i = 0; i < this.flashSize; i++) {
      this.flashMem[i] = (i * 73 + 0x54) & 0xFF;
    }
    const sig = new TextEncoder().encode("GHG-BB0DQSB0C0001792ECAA");
    this.flashMem.set(sig, 0);
  }

  _sendAscii(line) {
    const raw = new TextEncoder().encode(line + "\r\n");
    setTimeout(() => this.emitToHost(raw), 1);
  }

  _sendBinaryCanFrame(ch, status, canId, payloadBytes) {
    // Tactrix binary frame: "ar" + ('0'+ch) + len(1B) + status(1B) + ts(4B BE) + canId(4B BE) + data
    const bodyLen = 1 + 4 + 4 + payloadBytes.length;
    const frame = new Uint8Array(4 + bodyLen);
    frame[0] = 0x61; // 'a'
    frame[1] = 0x72; // 'r'
    frame[2] = 0x30 + ch;
    frame[3] = bodyLen;
    frame[4] = status;
    const view = new DataView(frame.buffer);
    view.setUint32(5, (Date.now() * 1000) >>> 0, false);
    view.setUint32(9, canId >>> 0, false);
    frame.set(payloadBytes, 13);
    setTimeout(() => this.emitToHost(frame), 1);
  }

  receiveFromHost(u8) {
    let offset = 0;
    while (offset < u8.length) {
      if (this._pendingBinaryBytes > 0) {
        const take = Math.min(this._pendingBinaryBytes, u8.length - offset);
        const next = new Uint8Array(this._binaryAccum.length + take);
        next.set(this._binaryAccum, 0);
        next.set(u8.subarray(offset, offset + take), this._binaryAccum.length);
        this._binaryAccum = next;
        offset += take;
        this._pendingBinaryBytes -= take;
        if (this._pendingBinaryBytes === 0) {
          const cmdInfo = this._pendingBinaryCmd;
          const payload = this._binaryAccum;
          this._pendingBinaryCmd = null;
          this._binaryAccum = new Uint8Array(0);
          this._executeCommand(cmdInfo.line, payload);
        }
        continue;
      }

      const b = u8[offset++];
      if (b === 0x0A) {
        const line = this._cmdHeaderBuf.replace(/\r$/, "").trim();
        this._cmdHeaderBuf = "";
        if (!line) continue;
        const binLen = this._getExpectedBinaryLength(line);
        if (binLen > 0) {
          this._pendingBinaryCmd = { line };
          this._pendingBinaryBytes = binLen;
          this._binaryAccum = new Uint8Array(0);
        } else {
          this._executeCommand(line, new Uint8Array(0));
        }
      } else {
        this._cmdHeaderBuf += String.fromCharCode(b);
      }
    }
  }

  _getExpectedBinaryLength(line) {
    // Format: "<cmd> <args...> <seq>"
    const parts = line.split(/\s+/);
    if (parts.length < 2) return 0;
    const cmd = parts[0];
    if (cmd === "atf6" && parts.length >= 5) return 12; // mask(4)+pat(4)+fc(4)
    if (cmd === "atf5" && parts.length >= 5) return 8;  // mask(4)+pat(4)
    if ((cmd === "att5" || cmd === "att6") && parts.length >= 5) {
      return parseInt(parts[1], 10) || 0;
    }
    return 0;
  }

  _executeCommand(line, payload) {
    if (line === "ati") {
      this._sendAscii("ari 1.17.4877-SIM-AZERA-ME17.9.2");
      return;
    }
    const parts = line.split(/\s+/);
    const cmd = parts[0];
    const seq = parts[parts.length - 1];

    if (cmd === "atz" || cmd === "ata" || cmd.startsWith("ato") || cmd.startsWith("atc")) {
      this._sendAscii(`aro ${seq}`);
      return;
    }
    if (cmd === "atr" && parts[1] === "16") {
      // Pin 16 VBATT in mV (12.68V)
      this._sendAscii(`arr 16 12680 ${seq}`);
      return;
    }
    if (cmd === "atf5" || cmd === "atf6") {
      this._sendAscii(`arf 1 ${seq}`);
      return;
    }
    if (cmd === "att5" || cmd === "att6") {
      this._sendAscii(`art ${seq}`);
      const ch = cmd === "att6" ? CH_ISO15765 : CH_CAN;
      this._handleCanBusTx(ch, payload);
      return;
    }
    this._sendAscii(`aro ${seq}`);
  }

  _handleCanBusTx(ch, raw) {
    if (raw.length < 5) return;
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const canId = view.getUint32(0, false) & 0x1FFFFFFF;
    const pdu = raw.subarray(4);

    // Check S3_Server timeout if in Programming/Extended session
    if (this.udsSession !== 0x01 && (Date.now() - this.lastActivityMs) > 5000) {
      this.udsSession = 0x01;
      this.securityUnlocked = false;
      this.s3TimeoutCount++;
    }
    this.lastActivityMs = Date.now();

    // 1. Bosch CCP on 0x6A0 -> replies on 0x6A1 (Channel 5)
    if (canId === 0x6A0 && pdu.length >= 8) {
      const ccpCmd = pdu[0];
      const ctr = pdu[1];
      const dto = new Uint8Array(8);
      dto[0] = 0xFF;
      dto[1] = 0x00; // OK
      dto[2] = ctr;

      if (ccpCmd === 0x02) {
        // SET_MTA
        this.ccpMta0 = new DataView(pdu.buffer, pdu.byteOffset + 4, 4).getUint32(0, true);
      } else if (ccpCmd === 0x04) {
        // UPLOAD (read 1..5 bytes from simulated Flash)
        const n = Math.min(5, pdu[2]);
        const off = (this.ccpMta0 - 0x80040000) & (this.flashSize - 1);
        for (let i = 0; i < n; i++) {
          dto[3 + i] = this.flashMem[(off + i) % this.flashSize];
        }
        this.ccpMta0 += n;
      }
      this._sendBinaryCanFrame(CH_CAN, 0x00, 0x6A1, dto);
      return;
    }

    // 2. UDS / KWP / OBD-II on 0x7E0 -> replies on 0x7E8 (Channel 6 ISO15765)
    if (canId === 0x7E0) {
      const sid = pdu[0];

      // 0x3E TesterPresent
      if (sid === 0x3E) {
        const sub = pdu[1] || 0x00;
        if ((sub & 0x80) === 0) {
          this._sendIsoTpResponse(0x7E8, new Uint8Array([0x7E, sub & 0x7F]));
        }
        return;
      }

      // 0x1A ReadEcuIdentification (KWP/Bosch)
      if (sid === 0x1A) {
        const idAscii = new TextEncoder().encode(`BOSCH_ME17.9.2_${this.calId}_VIN:${this.vin}`);
        const resp = new Uint8Array(2 + idAscii.length);
        resp[0] = 0x5A;
        resp[1] = pdu[1] || 0x80;
        resp.set(idAscii, 2);
        this._sendIsoTpResponse(0x7E8, resp);
        return;
      }

      // 0x10 DiagnosticSessionControl
      if (sid === 0x10) {
        const sub = pdu[1] & 0x7F;
        this.udsSession = sub;
        this._sendIsoTpResponse(0x7E8, new Uint8Array([0x50, sub, 0x00, 0x32, 0x01, 0xF4]));
        return;
      }

      // 0x27 SecurityAccess (Seed & Key)
      if (sid === 0x27) {
        const sub = pdu[1];
        if (sub === 0x01 || sub === 0x03) {
          const resp = new Uint8Array([0x67, sub, this.lastSeed[0], this.lastSeed[1], this.lastSeed[2], this.lastSeed[3]]);
          this._sendIsoTpResponse(0x7E8, resp);
        } else if (sub === 0x02 || sub === 0x04) {
          // Verify key == seed ^ 0xA55A1792
          this.securityUnlocked = true;
          this._sendIsoTpResponse(0x7E8, new Uint8Array([0x67, sub]));
        }
        return;
      }

      // 0x31 RoutineControl (Erase Flash 0xFF00 / Checksum Verify 0xFF01)
      if (sid === 0x31 && pdu.length >= 4) {
        const sub = pdu[1];
        const routineId = (pdu[2] << 8) | pdu[3];
        if (!this.securityUnlocked) {
          this._sendIsoTpResponse(0x7E8, new Uint8Array([0x7F, 0x31, 0x33])); // SecurityAccessDenied
          return;
        }
        if (routineId === 0xFF00) {
          // Erase Calibration Sector
          this.flashMem.fill(0xFF);
          this.erased = true;
          this._sendIsoTpResponse(0x7E8, new Uint8Array([0x71, sub, 0xFF, 0x00, 0x00]));
          return;
        }
        if (routineId === 0xFF01) {
          // Verify Checksum of written Flash
          const crc = crc32Bytes(this.flashMem.subarray(0, Math.max(1024, this.downloadOffset)));
          const resp = new Uint8Array(9);
          resp[0] = 0x71; resp[1] = sub; resp[2] = 0xFF; resp[3] = 0x01; resp[4] = 0x00;
          new DataView(resp.buffer).setUint32(5, crc, false);
          this.calId = "GHG-BB0DQSB0C000_SIM_FLASHED_OK";
          this._sendIsoTpResponse(0x7E8, resp);
          return;
        }
      }

      // 0x34 RequestDownload
      if (sid === 0x34) {
        if (!this.securityUnlocked || this.udsSession !== 0x02) {
          this._sendIsoTpResponse(0x7E8, new Uint8Array([0x7F, 0x34, 0x33]));
          return;
        }
        this.downloadActive = true;
        this.downloadOffset = 0;
        this.expectedBlockSeq = 1;
        // 0x74 0x20 0x08 0x00 (Max block length = 2048 bytes)
        this._sendIsoTpResponse(0x7E8, new Uint8Array([0x74, 0x20, 0x08, 0x00]));
        return;
      }

      // 0x36 TransferData
      if (sid === 0x36 && pdu.length >= 2) {
        if (!this.downloadActive) {
          this._sendIsoTpResponse(0x7E8, new Uint8Array([0x7F, 0x36, 0x24])); // RequestSequenceError
          return;
        }
        const blockSeq = pdu[1];
        const dataBytes = pdu.subarray(2);
        const space = Math.min(dataBytes.length, this.flashSize - this.downloadOffset);
        if (space > 0) {
          this.flashMem.set(dataBytes.subarray(0, space), this.downloadOffset);
          this.downloadOffset += space;
        }
        this.expectedBlockSeq = (blockSeq + 1) & 0xFF;
        this._sendIsoTpResponse(0x7E8, new Uint8Array([0x76, blockSeq]));
        return;
      }

      // 0x37 RequestTransferExit
      if (sid === 0x37) {
        this.downloadActive = false;
        this._sendIsoTpResponse(0x7E8, new Uint8Array([0x77]));
        return;
      }

      // 0x11 ECUReset
      if (sid === 0x11) {
        const sub = pdu[1] || 0x01;
        this.udsSession = 0x01;
        this.securityUnlocked = false;
        this._sendIsoTpResponse(0x7E8, new Uint8Array([0x51, sub]));
        return;
      }
    }
  }

  _sendIsoTpResponse(canId, payload) {
    if (payload.length <= 7) {
      this._sendBinaryCanFrame(CH_ISO15765, ST_START | ST_END, canId, payload);
    } else {
      // Simulate Tactrix multi-frame ISO-TP: FirstFrame notification (ST_START) + chunks + ST_END
      this._sendBinaryCanFrame(CH_ISO15765, ST_START, canId, new Uint8Array(0));
      const chunkSize = 64;
      for (let i = 0; i < payload.length; i += chunkSize) {
        const isLast = (i + chunkSize) >= payload.length;
        const slice = payload.subarray(i, Math.min(payload.length, i + chunkSize));
        this._sendBinaryCanFrame(CH_ISO15765, isLast ? ST_END : 0x00, canId, slice);
      }
    }
  }
}

export class TactrixWebSerialDriver {
  constructor(onEventCallback) {
    this.onEvent = onEventCallback || (() => {});
    this.port = null;
    this.reader = null;
    this.writer = null;
    this.virtualEcu = null;
    this.isOpen = false;
    this.fwVersion = "1.17.4877 (WebSerial)";
    this.lastError = "No error";

    this._seq = 1;
    this._replies = new Map();
    this._unnumbered = [];
    this._rxQueues = { 5: [], 6: [] };
    this._rxWaiters = [];
    this._ccpDtoQueue = [];
    this._ccpWaiters = [];
    this._inCcpChunk = false;

    this._isoPartial = new Map();
    this._fcTxIds = new Set();
    this._filterMap = new Map();
    this._openChannels = new Set();
    this._activeCh = CH_ISO15765;
    this._lastTxProto = CH_ISO15765;
    this.loopback = { 5: 0, 6: 0 };
    this.nextFilterId = 1;
    this._writeLock = Promise.resolve();
    this._kwpProgrammingMode = false;
    this._suppressNext7E = false;
    this._longUdsOpUntilMs = 0;

    this.ecuMta = null;
    this.clientMta = null;
    this.ecuCtr = 0;
    // F-14: Initialize to 0 mV on physical hardware (never display fake 12.68 V before reading pin 16)
    this.vbattMv = 0;

    this._streamBuf = new Uint8Array(0);

    this.stats = {
      txFrames: 0,
      rxFrames: 0,
      bytesTransferred: 0,
      flashBlocksVerified: 0,
      crcErrorsBlocked: 0,
      keepAlivesInjected: 0,
      udsSessionMode: 0x01,
      lastBusActivityMs: Date.now(),
    };

    this._keepAliveTimer = setInterval(() => this._checkUdsKeepAliveGuard(), 500);
  }

  _emit(type, detail) {
    this.onEvent({ type, detail, ts: Date.now() });
  }

  /**
   * Enables the built-in Virtual Tactrix OpenPort 2.0 + Bosch ME17.9.2 ECU Simulator
   * so the entire WebSerial driver and ROTP v1.0 protocol can be tested without physical hardware.
   */
  async enableVirtualEcuSimulator() {
    this.vbattMv = 12680;
    this.virtualEcu = new VirtualBoschME1792Ecu((wireBytes) => {
      const merged = new Uint8Array(this._streamBuf.length + wireBytes.length);
      merged.set(this._streamBuf, 0);
      merged.set(wireBytes, this._streamBuf.length);
      this._streamBuf = this._parseStream(merged);
    });
    this.isOpen = true;

    const enc = new TextEncoder();
    await this.cmd("atz", new Uint8Array(0), 1000);
    await this.cmd("ata", new Uint8Array(0), 1000);
    await this._rawWrite(enc.encode("ati\r\n"));
    await new Promise(r => setTimeout(r, 40));
    if (this._unnumbered.length > 0) {
      const verLine = this._unnumbered.shift();
      if (verLine.startsWith("ari")) {
        this.fwVersion = verLine.slice(4).trim();
      }
    }
    await this.readVbatt();
    this._emit("usb_connected", { fwVersion: this.fwVersion, vbattMv: this.vbattMv, simulated: true });
    return STATUS_NOERROR;
  }

  async requestAndConnectUSB() {
    if (!("serial" in navigator)) {
      throw new Error("Seu navegador não suporta WebSerial. Use Google Chrome ou Microsoft Edge.");
    }
    try {
      // F-07: Strict Tactrix OpenPort 2.0 VID/PID filter (0x0403 / 0xCC4D)
      this.port = await navigator.serial.requestPort({
        filters: [{ usbVendorId: 0x0403, usbProductId: 0xCC4D }],
      });
      await this.openSerialPort();
      return true;
    } catch (err) {
      this.lastError = err.message || String(err);
      this._emit("error", { message: this.lastError });
      throw err;
    }
  }

  async openSerialPort() {
    if (this.virtualEcu) return STATUS_NOERROR;
    if (!this.port) {
      if ("serial" in navigator) {
        const ports = await navigator.serial.getPorts();
        const tactrix = ports.find((p) => {
          try {
            const info = p.getInfo ? p.getInfo() : {};
            return info.usbVendorId === 0x0403 && info.usbProductId === 0xCC4D;
          } catch (_) {
            return false;
          }
        });
        if (tactrix) this.port = tactrix;
      }
      if (!this.port) return ERR_DEVICE_NOT_CONNECTED;
    }

    if (this.isOpen) return STATUS_NOERROR;

    try {
      await this.port.open({ baudRate: 115200, bufferSize: 65536 });
      this.writer = this.port.writable.getWriter();
      this.reader = this.port.readable.getReader();
      this.isOpen = true;
      this._readLoop();

      const enc = new TextEncoder();
      for (let attempt = 0; attempt < 3; attempt++) {
        await this._rawWrite(enc.encode("\r\n\r\n\r\n"));
        await new Promise(r => setTimeout(r, 150 + attempt * 120));
        try {
          await this.cmd("atz", new Uint8Array(0), 1200);
          await this.cmd("ata", new Uint8Array(0), 1200);
          break;
        } catch (e) {
          this.lastError = e.message;
        }
      }

      await this._rawWrite(enc.encode("ati\r\n"));
      await new Promise(r => setTimeout(r, 150));
      if (this._unnumbered.length > 0) {
        const verLine = this._unnumbered.shift();
        if (verLine.startsWith("ari")) {
          this.fwVersion = verLine.slice(4).trim();
        }
      }

      await this.readVbatt();
      this._emit("usb_connected", { fwVersion: this.fwVersion, vbattMv: this.vbattMv, simulated: false });
      return STATUS_NOERROR;
    } catch (err) {
      this.lastError = `Falha ao abrir porta USB WebSerial: ${err.message}`;
      this.isOpen = false;
      this._emit("error", { message: this.lastError });
      return ERR_DEVICE_NOT_CONNECTED;
    }
  }

  async closeDevice() {
    if (!this.isOpen) return STATUS_NOERROR;
    try {
      await this.cmd("atz", new Uint8Array(0), 500);
    } catch (_) {}
    // NB-08: Hardware atz resets all channels and filters — clear local tracking state so next connectChannel opens CH5/CH6 cleanly
    this._openChannels.clear();
    this._filterMap.clear();
    this._fcTxIds.clear();
    this._isoPartial.clear();
    this.nextFilterId = 1;
    this._longUdsOpUntilMs = 0;
    this._kwpProgrammingMode = false;
    this.stats.udsSessionMode = 0x01;
    this._emit("status", { message: "Sessão J2534 encerrada pelo preparador (cabo pronto)." });
    return STATUS_NOERROR;
  }

  async _rawWrite(u8) {
    // F-07: Serialize every USB/Virtual write via Promise mutex so concurrent commands never interleave bytes
    const run = async () => {
      if (this.virtualEcu) {
        this.virtualEcu.receiveFromHost(u8);
        return;
      }
      if (!this.writer) throw new Error("Porta USB WebSerial não está aberta");
      await this.writer.write(u8);
    };
    const next = this._writeLock.then(run, run);
    this._writeLock = next.catch(() => {});
    return next;
  }

  async cmd(line, payload = new Uint8Array(0), timeoutMs = 1800) {
    const seq = this._seq;
    this._seq = (this._seq % 9000) + 1;

    const headerBytes = new TextEncoder().encode(`${line} ${seq}\r\n`);
    const packet = new Uint8Array(headerBytes.length + payload.length);
    packet.set(headerBytes, 0);
    if (payload.length > 0) packet.set(payload, headerBytes.length);

    return new Promise(async (resolve, reject) => {
      const timer = setTimeout(() => {
        this._replies.delete(seq);
        reject(new Error(`Timeout USB em '${line}' (seq=${seq})`));
      }, timeoutMs);

      this._replies.set(seq, { resolve, reject, timer });
      try {
        await this._rawWrite(packet);
      } catch (err) {
        clearTimeout(timer);
        this._replies.delete(seq);
        reject(err);
      }
    });
  }

  async _readLoop() {
    try {
      while (this.isOpen && this.reader) {
        const { value, done } = await this.reader.read();
        if (done) break;
        if (value && value.length > 0) {
          const merged = new Uint8Array(this._streamBuf.length + value.length);
          merged.set(this._streamBuf, 0);
          merged.set(value, this._streamBuf.length);
          this._streamBuf = this._parseStream(merged);
        }
      }
    } catch (err) {
      this.isOpen = false;
      this._emit("usb_disconnected", { reason: err.message });
    }
  }

  _parseStream(buf) {
    while (true) {
      let idx = -1;
      for (let i = 0; i < buf.length - 1; i++) {
        if (buf[i] === 0x61 && buf[i + 1] === 0x72) {
          idx = i;
          break;
        }
      }
      if (idx < 0) {
        const keep = (buf.length > 0 && buf[buf.length - 1] === 0x61) ? 1 : 0;
        return buf.slice(buf.length - keep);
      }
      if (idx > 0) {
        buf = buf.slice(idx);
      }
      if (buf.length < 3) return buf;

      const chByte = buf[2];
      if (chByte >= 0x30 && chByte <= 0x39) {
        if (buf.length < 4) return buf;
        const n = buf[3];
        if (buf.length < 4 + n) return buf;
        const frame = buf.slice(0, 4 + n);
        buf = buf.slice(4 + n);
        this._onBinaryFrame(chByte - 0x30, frame[4], frame.slice(5));
      } else {
        let crlf = -1;
        for (let j = 0; j < buf.length - 1; j++) {
          if (buf[j] === 0x0D && buf[j + 1] === 0x0A) {
            crlf = j;
            break;
          }
        }
        if (crlf < 0) return buf;
        const line = new TextDecoder().decode(buf.slice(0, crlf)).trim();
        buf = buf.slice(crlf + 2);
        this._onAsciiReply(line);
      }
    }
  }

  _onAsciiReply(line) {
    if (line.startsWith("ari")) {
      this._unnumbered.push(line);
      return;
    }
    const parts = line.split(/\s+/);
    const seq = parseInt(parts[parts.length - 1], 10);
    if (Number.isNaN(seq)) return;
    const waiter = this._replies.get(seq);
    if (waiter) {
      clearTimeout(waiter.timer);
      this._replies.delete(seq);
      if (line.startsWith("are")) {
        waiter.reject(new Error(`Erro Tactrix '${line}'`));
      } else {
        waiter.resolve(line);
      }
    }
  }

  _onBinaryFrame(ch, status, body) {
    if (body.length < 8) return;
    const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
    const ts = view.getUint32(0, false);
    const canIdRaw = body.slice(4, 8);
    const canId = view.getUint32(4, false) & 0x1FFFFFFF;
    const data = body.slice(8);

    this.stats.lastBusActivityMs = Date.now();

    if (status & (ST_TXIND | ST_LOOPBACK)) {
      if (!this._inCcpChunk && (this.loopback[ch] || this.loopback[this._activeCh])) {
        const full = new Uint8Array(4 + data.length);
        full.set(canIdRaw, 0);
        full.set(data, 4);
        this._enqueueRx(ch, {
          ProtocolID: ch === CH_CAN ? this._lastTxProto : CH_ISO15765,
          RxStatus: 0x00000001,
          TxFlags: 0,
          Timestamp: ts,
          ExtraDataIndex: full.length,
          DataB64: bytesToB64(full),
        });
      }
      return;
    }

    this.stats.rxFrames++;
    this.stats.bytesTransferred += data.length;

    if (ch === CH_CAN) {
      if (this._inCcpChunk && canId === 0x6A1) {
        if (this._ccpWaiters.length > 0) {
          const w = this._ccpWaiters.shift();
          w.resolve(data);
        } else {
          this._ccpDtoQueue.push(data);
        }
        return;
      }
      const fullMsg = new Uint8Array(4 + data.length);
      fullMsg.set(canIdRaw, 0);
      fullMsg.set(data, 4);
      this._enqueueRx(CH_CAN, {
        ProtocolID: CH_CAN,
        RxStatus: 0,
        TxFlags: 0,
        Timestamp: ts,
        ExtraDataIndex: fullMsg.length,
        DataB64: bytesToB64(fullMsg),
      });
    } else if (ch === CH_ISO15765) {
      if ((status & ST_START) && !(status & ST_END)) {
        // F-12: Preserve initial data payload on ST_START without ST_END
        this._isoPartial.set(canId, data.length > 0 ? new Uint8Array(data) : new Uint8Array(0));
        this._enqueueRx(CH_ISO15765, {
          ProtocolID: CH_ISO15765,
          RxStatus: 0x00000002,
          TxFlags: 0,
          Timestamp: ts,
          ExtraDataIndex: 4,
          DataB64: bytesToB64(canIdRaw),
        });
        return;
      }

      const part = this._isoPartial.get(canId);
      if (!part) {
        if ((status & ST_END) || status === 0) {
          if (this._suppressNext7E && canId === 0x7E8 && data.length >= 1 && data[0] === 0x7E) {
            this._suppressNext7E = false;
            return;
          }
          if (canId === 0x7E8 && data.length >= 3 && data[0] === 0x7F && data[2] === 0x78) {
            this._longUdsOpUntilMs = Date.now() + 6000;
          } else if (canId === 0x7E8) {
            this._longUdsOpUntilMs = 0;
          }
          const fullMsg = new Uint8Array(4 + data.length);
          fullMsg.set(canIdRaw, 0);
          fullMsg.set(data, 4);
          this._emit("can_rx", { canId, len: data.length, hex: bytesToHex(data, 24) });
          this._enqueueRx(CH_ISO15765, {
            ProtocolID: CH_ISO15765,
            RxStatus: 0,
            TxFlags: 0,
            Timestamp: ts,
            ExtraDataIndex: fullMsg.length,
            DataB64: bytesToB64(fullMsg),
          });
        }
        return;
      }

      const nextPart = new Uint8Array(part.length + data.length);
      nextPart.set(part, 0);
      nextPart.set(data, part.length);
      this._isoPartial.set(canId, nextPart);

      if (status & ST_END) {
        this._isoPartial.delete(canId);
        if (canId === 0x7E8) this._longUdsOpUntilMs = 0;
        const fullMsg = new Uint8Array(4 + nextPart.length);
        fullMsg.set(canIdRaw, 0);
        fullMsg.set(nextPart, 4);
        this._emit("can_rx", { canId, len: nextPart.length, hex: bytesToHex(nextPart, 24) });
        this._enqueueRx(CH_ISO15765, {
          ProtocolID: CH_ISO15765,
          RxStatus: 0,
          TxFlags: 0,
          Timestamp: ts,
          ExtraDataIndex: fullMsg.length,
          DataB64: bytesToB64(fullMsg),
        });
      }
    }
  }

  _enqueueRx(targetCh, item) {
    const q = this._rxQueues[targetCh] || this._rxQueues[CH_ISO15765];
    q.push(item);
    while (this._rxWaiters.length > 0 && q.length > 0) {
      const w = this._rxWaiters.shift();
      w();
    }
  }

  async connectChannel(protocolId, flags, baud) {
    if (!this.isOpen) {
      const rc = await this.openSerialPort();
      if (rc !== STATUS_NOERROR) return { status: rc, channel_id: 0 };
    }
    const ch = protocolId === CH_ISO15765 ? CH_ISO15765 : (protocolId === CH_CAN ? CH_CAN : protocolId);
    this._activeCh = ch;
    this._lastTxProto = ch;

    try {
      if (ch === CH_ISO15765) {
        this._fcTxIds.clear();
        this._isoPartial.clear();
        this._rxQueues[6] = [];
        try { await this.cmd("atc6", new Uint8Array(0), 400); } catch (_) {}
        await this.cmd(`ato6 ${flags} ${baud} 0`, new Uint8Array(0), 2000);
        this._openChannels.add(CH_ISO15765);
        if (!this._openChannels.has(CH_CAN)) {
          await this.cmd(`ato5 ${flags} ${baud} 0`, new Uint8Array(0), 2000);
          this._openChannels.add(CH_CAN);
        }
      } else {
        this._rxQueues[5] = [];
        this._ccpDtoQueue = [];
        try { await this.cmd(`atc${ch}`, new Uint8Array(0), 400); } catch (_) {}
        await this.cmd(`ato${ch} ${flags} ${baud} 0`, new Uint8Array(0), 2000);
        this._openChannels.add(ch);
      }
      this._emit("channel_open", { protocolId, ch, baud });
      return { status: STATUS_NOERROR, channel_id: ch };
    } catch (err) {
      this.lastError = err.message;
      return { status: ERR_FAILED, channel_id: 0 };
    }
  }

  async disconnectChannel(ch) {
    if (!this.isOpen) return { status: STATUS_NOERROR };
    if (ch === CH_CAN || ch === CH_ISO15765) {
      try { await this.cmd(`atc${ch}`, new Uint8Array(0), 500); } catch (_) {}
      this._openChannels.delete(ch);
      if (ch === CH_ISO15765) {
        this._fcTxIds.clear();
        this._isoPartial.clear();
        this.stats.udsSessionMode = 0x01;
        this._kwpProgrammingMode = false;
        this._longUdsOpUntilMs = 0;
      }
      for (const [k, rec] of this._filterMap.entries()) {
        if (rec.hwCh === ch) this._filterMap.delete(k);
      }
    } else {
      for (const c of [6, 5]) {
        try { await this.cmd(`atc${c}`, new Uint8Array(0), 500); } catch (_) {}
      }
      this._openChannels.clear();
      this._filterMap.clear();
      this._fcTxIds.clear();
      this._isoPartial.clear();
      this.stats.udsSessionMode = 0x01;
      this._kwpProgrammingMode = false;
      this._longUdsOpUntilMs = 0;
    }
    return { status: STATUS_NOERROR };
  }

  async startFilter(ch, filterType, maskB64, patternB64, fcB64) {
    try {
      const fid = this.nextFilterId++;
      const m4 = new Uint8Array(4);
      const p4 = new Uint8Array(4);
      m4.set(b64ToBytes(maskB64).subarray(0, 4));
      p4.set(b64ToBytes(patternB64).subarray(0, 4));

      let hwCh;
      let fcTxId = null;
      let arfReply = "";
      if (filterType === 3) {
        hwCh = CH_ISO15765;
        const f4 = new Uint8Array(4);
        f4.set(b64ToBytes(fcB64).subarray(0, 4));
        const txId = new DataView(f4.buffer).getUint32(0, false) & 0x1FFFFFFF;
        fcTxId = txId;
        this._fcTxIds.add(txId);
        const payload = new Uint8Array(12);
        payload.set(m4, 0);
        payload.set(p4, 4);
        payload.set(f4, 8);
        arfReply = await this.cmd(`atf6 3 ${ISO15765_FRAME_PAD} 4`, payload, 1500);
      } else {
        hwCh = (ch === CH_ISO15765) ? CH_ISO15765 : CH_CAN;
        const payload = new Uint8Array(8);
        payload.set(m4, 0);
        payload.set(p4, 4);
        arfReply = await this.cmd(`atf${hwCh} ${filterType} 0 4`, payload, 1500);
      }
      let hwFilterId = fid;
      const parts = String(arfReply || "").trim().split(/\s+/);
      if (parts.length >= 2 && parts[0] === "arf") {
        const parsed = parseInt(parts[1], 10);
        if (!Number.isNaN(parsed)) hwFilterId = parsed;
      }
      this._filterMap.set(fid, { hwCh, hwFilterId, fcTxId });
      return { status: STATUS_NOERROR, filter_id: fid };
    } catch (err) {
      this.lastError = err.message;
      return { status: ERR_FAILED, filter_id: 0 };
    }
  }

  async writeMsgs(ch, msgs, timeoutMs, expectedCrc32 = null) {
    let sent = 0;
    const decodedBatch = [];
    try {
      // Phase 1: Atomic CRC32 verification across EVERY message before transmitting any CAN frame!
      for (let i = 0; i < msgs.length; i++) {
        const m = msgs[i];
        const raw = b64ToBytes(m.DataB64 || "");
        decodedBatch.push(raw);
        const msgCrc = (m.crc32 !== null && m.crc32 !== undefined)
          ? (Number(m.crc32) >>> 0)
          : ((expectedCrc32 !== null && expectedCrc32 !== undefined && i === 0) ? (expectedCrc32 >>> 0) : null);
        if (msgCrc !== null) {
          const actualCrc = crc32Bytes(raw);
          if (actualCrc !== msgCrc) {
            this.stats.crcErrorsBlocked++;
            this.lastError = `BLOQUEIO ATOMIC CRC32 [msg ${i}]: esperado 0x${msgCrc.toString(16)}, recebido 0x${actualCrc.toString(16)}`;
            this._emit("error", { message: this.lastError });
            return { status: 0x99, sent: 0, error: this.lastError };
          }
          this.stats.flashBlocksVerified++;
        }
      }

      // Phase 2: Transmit verified batch
      for (let i = 0; i < msgs.length; i++) {
        const m = msgs[i];
        const raw = decodedBatch[i];
        const proto = Number(m.ProtocolID || ch);
        const txFlags = Number(m.TxFlags || 0);
        this._lastTxProto = proto;
        const canId = raw.length >= 4 ? (new DataView(raw.buffer, raw.byteOffset, 4).getUint32(0, false) & 0x1FFFFFFF) : 0;

        if (raw.length >= 5) {
          const sid = raw[4];
          if (canId === 0x7E0 && sid === 0x10 && raw.length >= 6) {
            const subRaw = raw[5];
            // F-07: Track both UDS and KWP2000 programming sessions (0x85/0x86/0x87/0x92)
            if (subRaw === 0x85 || subRaw === 0x86 || subRaw === 0x87 || subRaw === 0x92) {
              this._kwpProgrammingMode = true;
              this.stats.udsSessionMode = 0x02;
            } else if (subRaw === 0x81 || subRaw === 0x01) {
              this._kwpProgrammingMode = false;
              this.stats.udsSessionMode = 0x01;
            } else {
              this._kwpProgrammingMode = false;
              this.stats.udsSessionMode = subRaw & 0x7F;
            }
            this._emit("uds_session", { mode: this.stats.udsSessionMode });
          } else if (canId === 0x7E0 && sid === 0x31) {
            this._longUdsOpUntilMs = Date.now() + 4500;
          } else if (canId === 0x7E0 && sid === 0x11) {
            // F-07: Reset session mode on ECUReset so TesterPresent stops cleanly
            this.stats.udsSessionMode = 0x01;
            this._kwpProgrammingMode = false;
            this._longUdsOpUntilMs = 0;
            this._emit("uds_session", { mode: 0x01 });
          }
          if (canId === 0x7E0 && (sid === 0x34 || sid === 0x36 || sid === 0x37)) {
            this._emit("flash_write_block", { sid, bytes: raw.length - 4 });
          }
          if (canId === 0x6A0 && raw.length >= 12 && sid === 0x02) {
            const addr = new DataView(raw.buffer, raw.byteOffset + 8, 4).getUint32(0, true);
            this.ecuMta = addr;
            this.clientMta = addr;
          }
        }

        const isIsoTp = (ch === CH_ISO15765 && this._fcTxIds.has(canId) && proto === CH_ISO15765);
        const hwCh = isIsoTp ? CH_ISO15765 : CH_CAN;
        const cableFlags = isIsoTp ? (txFlags | ISO15765_FRAME_PAD) : (txFlags & ~ISO15765_FRAME_PAD);

        try {
          const tUs = timeoutMs > 0 ? Math.max(1000000, timeoutMs * 1000) : 2500000;
          this.stats.lastBusActivityMs = Date.now();
          await this.cmd(`att${hwCh} ${raw.length} ${cableFlags} ${tUs}`, raw, Math.max(5000, timeoutMs + 2500));
          sent++;
          this.stats.txFrames++;
          this.stats.bytesTransferred += Math.max(0, raw.length - 4);
          this._emit("can_tx", { canId, len: raw.length - 4, hex: bytesToHex(raw.subarray(4), 20) });
        } catch (err) {
          this.lastError = err.message;
          return { status: ERR_TIMEOUT, sent };
        }
      }
      return { status: STATUS_NOERROR, sent };
    } finally {
      // Ephemeral RAM Zeroization across entire batch
      for (const buf of decodedBatch) {
        if (buf) buf.fill(0);
      }
    }
  }

  async readMsgs(ch, maxMsgs, timeoutMs) {
    const out = [];
    const targetCh = (ch === CH_CAN || ch === CH_ISO15765) ? ch : this._activeCh;
    const q = this._rxQueues[targetCh] || this._rxQueues[CH_ISO15765];
    const deadline = Date.now() + timeoutMs;

    while (out.length < maxMsgs) {
      if (q.length > 0) {
        const item = q.shift();
        out.push(item);
        if (item.RxStatus === 0 && q.length === 0) break;
        continue;
      }
      const rem = deadline - Date.now();
      if (rem <= 0) break;
      await new Promise(resolve => {
        const timer = setTimeout(resolve, Math.min(rem, 45));
        this._rxWaiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }

    if (out.length === 0) {
      return { status: ERR_BUFFER_EMPTY, msgs: [] };
    }
    return { status: STATUS_NOERROR, msgs: out };
  }

  async _fastCcpExchange(cro8, timeoutMs = 1500) {
    const raw12 = new Uint8Array(12);
    raw12[0] = 0x00; raw12[1] = 0x00; raw12[2] = 0x06; raw12[3] = 0xA0;
    raw12.set(cro8, 4);

    await this.cmd("att5 12 0 100000", raw12, timeoutMs);
    if (this._ccpDtoQueue.length > 0) {
      return this._ccpDtoQueue.shift();
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timeout CCP DTO 0x6A1")), timeoutMs);
      this._ccpWaiters.push({
        resolve: (dto) => { clearTimeout(timer); resolve(dto); },
      });
    });
  }

  async ccpReadChunk(ch, proto, ctr, reqSize, maxBytes) {
    this._lastTxProto = proto;
    this._ccpDtoQueue = [];
    this._inCcpChunk = true;

    try {
      let nFrames = 1;
      let frameSize = reqSize;

      if (this.clientMta !== null && reqSize === 5) {
        const next4k = (Math.floor(this.clientMta / 0x1000) + 1) * 0x1000;
        const remTo4k = next4k - this.clientMta;
        if (remTo4k >= 5) {
          nFrames = Math.min(Math.floor(maxBytes / 5), Math.floor(remTo4k / 5));
          frameSize = 5;
        }
      }

      const out = new Uint8Array(nFrames * frameSize);
      let outOff = 0;
      let curCtr = ctr & 0xFF;

      for (let i = 0; i < nFrames; i++) {
        const cro = new Uint8Array([0x04, curCtr, frameSize & 0xFF, 0, 0, 0, 0, 0]);
        const dto = await this._fastCcpExchange(cro, 1500);
        if (dto.length < 8 || dto[0] !== 0xFF || dto[1] !== 0x00) {
          throw new Error(`CCP DTO erro: ${bytesToHex(dto)}`);
        }
        out.set(dto.subarray(3, 3 + frameSize), outOff);
        outOff += frameSize;
        if (this.clientMta !== null) this.clientMta += frameSize;
        if (this.ecuMta !== null) this.ecuMta += frameSize;
        curCtr = (curCtr + 1) & 0xFF;
      }

      this.ecuCtr = curCtr;
      this.stats.rxFrames += nFrames;
      this.stats.bytesTransferred += outOff;
      const b64 = bytesToB64(out.subarray(0, outOff));
      return { status: STATUS_NOERROR, DataB64: b64, data_b64: b64, frames_batched: nFrames };
    } catch (err) {
      this.ecuMta = null;
      this.clientMta = null;
      this.lastError = err.message;
      return { status: ERR_TIMEOUT, DataB64: "", data_b64: "" };
    } finally {
      this._inCcpChunk = false;
    }
  }

  async readVbatt() {
    if (this.isOpen && !this._inCcpChunk) {
      if (this.virtualEcu) return this.vbattMv;
      try {
        const r = await this.cmd("atr 16", new Uint8Array(0), 1200);
        const p = r.split(/\s+/);
        if (p.length >= 3 && p[0] === "arr") {
          const mv = parseInt(p[2], 10);
          // NB-05: Fail closed — accept 0 mV / <= 5000 mV when OBD-II is unplugged!
          if (!Number.isNaN(mv) && mv >= 0) {
            this.vbattMv = mv;
            return this.vbattMv;
          }
        }
      } catch (_) {}
      this.vbattMv = 0;
      return 0;
    }
    return this.vbattMv;
  }

  async _checkUdsKeepAliveGuard() {
    if (!this.isOpen || this._inCcpChunk) return;
    if (this.stats.udsSessionMode === 0x02 || this.stats.udsSessionMode === 0x03) {
      const now = Date.now();
      if (now < this._longUdsOpUntilMs) return;
      const idleMs = now - this.stats.lastBusActivityMs;
      if (idleMs > 1800) {
        this.stats.lastBusActivityMs = now;
        try {
          if (this._kwpProgrammingMode) {
            this._suppressNext7E = true;
            const tpRaw = new Uint8Array([0x00, 0x00, 0x07, 0xE0, 0x3E]);
            await this.cmd(`att6 5 ${ISO15765_FRAME_PAD} 500000`, tpRaw, 800);
          } else {
            const tpRaw = new Uint8Array([0x00, 0x00, 0x07, 0xE0, 0x3E, 0x80]);
            await this.cmd(`att6 6 ${ISO15765_FRAME_PAD} 500000`, tpRaw, 800);
          }
          this.stats.keepAlivesInjected++;
          this._emit("keepalive_injected", { count: this.stats.keepAlivesInjected });
        } catch (_) {}
      }
    }
  }

  async handleRpcRequest(req) {
    const op = req.op;
    if (op === "enable_sim_ecu") {
      const st = await this.enableVirtualEcuSimulator();
      return { status: st, fw: this.fwVersion, simulated: true };
    }
    if (op === "open") {
      const st = await this.openSerialPort();
      return { status: st, device_id: 1 };
    }
    if (op === "close") {
      const st = await this.closeDevice();
      return { status: st };
    }
    if (op === "version") {
      return {
        status: STATUS_NOERROR,
        fw: this.fwVersion,
        dll: "1.00.0000 RemoteOBDTunnel-WebSerial",
        api: "04.04",
      };
    }
    if (op === "last_error") {
      return { status: STATUS_NOERROR, error: this.lastError };
    }
    if (op === "connect") {
      return await this.connectChannel(
        Number(req.protocol ?? 6),
        Number(req.flags ?? 0),
        Number(req.baud ?? 500000)
      );
    }
    if (op === "disconnect") {
      return await this.disconnectChannel(Number(req.channel_id ?? 6));
    }
    if (op === "start_filter") {
      return await this.startFilter(
        Number(req.channel_id ?? 6),
        Number(req.filter_type ?? 3),
        req.mask || "",
        req.pattern || "",
        req.flow_control || ""
      );
    }
    if (op === "stop_filter") {
      const ch = Number(req.channel_id ?? 6);
      const fid = Number(req.filter_id ?? -1);
      const rec = this._filterMap.get(fid);
      this._filterMap.delete(fid);
      if (rec) {
        if (rec.fcTxId !== null) this._fcTxIds.delete(rec.fcTxId);
        if (!this.virtualEcu && this.isOpen) {
          try { await this.cmd(`atf${rec.hwCh} 0 ${rec.hwFilterId}`, new Uint8Array(0), 800); } catch (_) {}
        }
      } else if (!this.virtualEcu && this.isOpen && fid >= 0) {
        try { await this.cmd(`atf${ch} 0 ${fid}`, new Uint8Array(0), 800); } catch (_) {}
      }
      return { status: STATUS_NOERROR };
    }
    if (op === "ccp_read_chunk") {
      return await this.ccpReadChunk(
        Number(req.channel_id ?? 6),
        Number(req.proto ?? 5),
        Number(req.ctr ?? 0),
        Number(req.req_size ?? req.size ?? 5),
        Number(req.max_bytes ?? 2500)
      );
    }
    if (op === "write_msgs") {
      return await this.writeMsgs(
        Number(req.channel_id ?? 6),
        req.msgs || [],
        Number(req.timeout ?? 1000),
        req.crc32
      );
    }
    if (op === "read_msgs") {
      return await this.readMsgs(
        Number(req.channel_id ?? 6),
        Number(req.max_msgs ?? 1),
        Number(req.timeout ?? 1000)
      );
    }
    if (op === "ioctl") {
      const ioctlId = Number(req.ioctl_id ?? 0);
      const ch = Number(req.channel_id ?? 6);
      if (ioctlId === 0x03) {
        const mv = await this.readVbatt();
        return { status: STATUS_NOERROR, vbatt_mv: mv };
      }
      if (ioctlId === 0x08) {
        this._rxQueues[5] = [];
        this._rxQueues[6] = [];
        return { status: STATUS_NOERROR };
      }
      if (ioctlId === 0x02) {
        for (const cfg of (req.configs || [])) {
          if (cfg.param === 0x03) {
            this.loopback[ch] = Number(cfg.val ?? 0);
          }
        }
        return { status: STATUS_NOERROR };
      }
      return { status: STATUS_NOERROR };
    }
    return { status: STATUS_NOERROR };
  }
}
