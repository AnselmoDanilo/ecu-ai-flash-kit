package com.rotp.edge;

import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.zip.CRC32;

/**
 * Tactrix OpenPort 2.0 Native Android USB-OTG (CDC-ACM) Driver + Edge Safety Engine.
 *
 * Implements:
 * - Direct USB Host CDC-ACM Bulk IN/OUT (no root, no external driver).
 * - Full Tactrix ASCII/binary stream protocol ('at*' / 'ar*', CH5 CAN, CH6 ISO15765).
 * - Turbo CCP Batch Read (ccp_read_chunk on 0x6A0/0x6A1) on the USB edge.
 * - Autonomous Edge TesterPresent (0x3E 0x80) every 1.5 s during UDS 0x10 0x02/0x03.
 * - Atomic CRC32 validation (ERR_CRC_MISMATCH = 0x99) + RAM buffer zeroization.
 * - Built-in VirtualBoschME1792Ecu simulator for risk-free end-to-end validation.
 */
public final class TactrixUsbDriver {

    public static final int STATUS_NOERROR = 0x00;
    public static final int ERR_FAILED = 0x07;
    public static final int ERR_DEVICE_NOT_CONNECTED = 0x08;
    public static final int ERR_TIMEOUT = 0x09;
    public static final int ERR_BUFFER_EMPTY = 0x10;
    public static final int ERR_CRC_MISMATCH = 0x99;

    private static final int CH_CAN = 5;
    private static final int CH_ISO15765 = 6;
    private static final int ST_START = 0x80;
    private static final int ST_END = 0x40;
    private static final int ST_LOOPBACK = 0x20;
    private static final int ST_TXIND = 0x10;
    private static final int ISO15765_FRAME_PAD = 0x40;

    public static final int TACTRIX_VID = 0x0403;
    public static final int TACTRIX_PID = 0xCC4D;

    public interface EventListener {
        void onDriverLog(String msg);
    }

    private final EventListener listener;
    private volatile UsbDeviceConnection usbConn;
    private volatile UsbInterface dataIface;
    private volatile UsbInterface commIface;
    private volatile UsbEndpoint epIn;
    private volatile UsbEndpoint epOut;
    private volatile Thread usbReadThread;

    private volatile boolean open = false;
    private volatile boolean simulated = false;
    private volatile String fwVersion = "—";
    private volatile String lastError = "No error";
    private volatile int vbattMv = 0;

    private int seqNum = 1;
    private final Object cmdWriteLock = new Object();
    private final Map<Integer, CompletableFuture<String>> asciiWaiters = new ConcurrentHashMap<>();
    private final ArrayDeque<String> unnumberedReplies = new ArrayDeque<>();

    private final Object rxLock = new Object();
    private final ArrayDeque<JSONObject> rxQueue5 = new ArrayDeque<>();
    private final ArrayDeque<JSONObject> rxQueue6 = new ArrayDeque<>();
    private final ArrayDeque<byte[]> ccpDtoQueue = new ArrayDeque<>();
    private volatile boolean inCcpChunk = false;

    private static final class FilterRecord {
        final int hwCh;
        final int hwFilterId;
        final Integer fcTxId;

        FilterRecord(int hwCh, int hwFilterId, Integer fcTxId) {
            this.hwCh = hwCh;
            this.hwFilterId = hwFilterId;
            this.fcTxId = fcTxId;
        }
    }

    private final Map<Integer, ByteArrayOutputStream> isoPartial = new ConcurrentHashMap<>();
    private final Set<Integer> fcTxIds = ConcurrentHashMap.newKeySet();
    private final Map<Integer, Integer> fcTxIdCounts = new ConcurrentHashMap<>();
    private final Map<Integer, FilterRecord> filterMap = new ConcurrentHashMap<>();
    private final Set<Integer> openChannels = ConcurrentHashMap.newKeySet();
    private volatile int activeCh = CH_ISO15765;
    private volatile int lastTxProto = CH_ISO15765;
    private final int[] loopback = new int[10];
    private int nextFilterId = 1;
    private volatile long longUdsOpUntilMs = 0L;

    private volatile long ecuMta = -1;
    private volatile long clientMta = -1;

    private byte[] streamBuf = new byte[0];
    private final Object streamLock = new Object();

    // Telemetry & Edge safety counters
    public volatile int txFrames = 0;
    public volatile int rxFrames = 0;
    public volatile long bytesTransferred = 0;
    public volatile int flashBlocksVerified = 0;
    public volatile int crcErrorsBlocked = 0;
    public volatile int keepAlivesInjected = 0;
    public volatile int udsSessionMode = 0x01;
    private volatile boolean kwpProgrammingMode = false;
    private volatile boolean wsLinkAlive = true;
    private volatile boolean suppressNext7E = false;
    private volatile long lastBusActivityMs = System.currentTimeMillis();

    // Virtual ECU state (active only when simulated == true)
    private final byte[] simFlash = new byte[65536];
    private volatile String simCalId = "GHG-BB0DQSB0C000_1792ECAA_SIM";
    private volatile boolean simUnlocked = false;
    private volatile boolean simDownloadActive = false;
    private volatile int simDownloadOff = 0;
    private volatile long simCcpMta = 0x80040000L;
    private final byte[] simSeed = new byte[]{0x3A, (byte) 0x91, (byte) 0xC4, 0x55};

    private volatile boolean alive = true;
    private final Thread keepAliveThread;

    public TactrixUsbDriver(EventListener listener) {
        this.listener = listener != null ? listener : msg -> {};
        for (int i = 0; i < simFlash.length; i++) {
            simFlash[i] = (byte) ((i * 73 + 0x5A) & 0xFF);
        }
        keepAliveThread = new Thread(this::keepAliveLoop, "ROTP-TesterPresent");
        keepAliveThread.setDaemon(true);
        keepAliveThread.start();
    }

    public boolean isOpen() { return open; }
    public boolean isSimulated() { return simulated; }
    public String getFwVersion() { return fwVersion; }
    public int getVbattMv() { return vbattMv; }
    public void setWsLinkAlive(boolean aliveFlag) { this.wsLinkAlive = aliveFlag; }

    public static UsbDevice findTactrixDevice(UsbManager usbManager) {
        if (usbManager == null) return null;
        HashMap<String, UsbDevice> map = usbManager.getDeviceList();
        for (UsbDevice d : map.values()) {
            // Strict Tactrix OpenPort 2.0 VID/PID match only (avoid sending ATZ to unrelated CDC devices)
            if (d.getVendorId() == TACTRIX_VID && d.getProductId() == TACTRIX_PID) {
                return d;
            }
        }
        return null;
    }

    public synchronized boolean enableSimulator() {
        closePhysicalUsbOnly();
        simulated = true;
        open = true;
        fwVersion = "1.17.4877-SIM-ME17.9.2";
        vbattMv = 12740;
        udsSessionMode = 0x01;
        simUnlocked = false;
        simCalId = "GHG-BB0DQSB0C000_1792ECAA_SIM";
        listener.onDriverLog("Modo Simulador ECU ME(G)17.9.2 ativado (VBATT=12.74V).");
        return true;
    }

    public synchronized void disableSimulator() {
        if (simulated) {
            simulated = false;
            open = false;
            fwVersion = "—";
            vbattMv = 0;
            udsSessionMode = 0x01;
            listener.onDriverLog("Simulador ECU desativado.");
        }
    }

    public synchronized boolean openPhysicalUsb(UsbManager usbManager, UsbDevice device) {
        closePhysicalUsbOnly();
        simulated = false;
        if (usbManager == null || device == null) {
            lastError = "Dispositivo USB nulo";
            return false;
        }
        UsbDeviceConnection conn = usbManager.openDevice(device);
        if (conn == null) {
            lastError = "Permissão USB negada ou falha ao abrir dispositivo";
            return false;
        }

        UsbInterface foundData = null;
        UsbInterface foundComm = null;
        UsbEndpoint foundIn = null;
        UsbEndpoint foundOut = null;

        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface iface = device.getInterface(i);
            if (iface.getInterfaceClass() == UsbConstants.USB_CLASS_COMM) {
                foundComm = iface;
            }
            UsbEndpoint tmpIn = null;
            UsbEndpoint tmpOut = null;
            for (int e = 0; e < iface.getEndpointCount(); e++) {
                UsbEndpoint ep = iface.getEndpoint(e);
                if (ep.getType() == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    if (ep.getDirection() == UsbConstants.USB_DIR_IN) tmpIn = ep;
                    else if (ep.getDirection() == UsbConstants.USB_DIR_OUT) tmpOut = ep;
                }
            }
            if (tmpIn != null && tmpOut != null) {
                foundData = iface;
                foundIn = tmpIn;
                foundOut = tmpOut;
            }
        }

        if (foundData == null || foundIn == null || foundOut == null) {
            conn.close();
            lastError = "Endpoints Bulk IN/OUT CDC-ACM não encontrados no cabo USB.";
            return false;
        }

        if (foundComm != null) conn.claimInterface(foundComm, true);
        if (!conn.claimInterface(foundData, true)) {
            conn.close();
            lastError = "Falha ao reivindicar interface USB CDC-DATA.";
            return false;
        }

        // CDC-ACM SET_LINE_CODING (115200 8N1) & SET_CONTROL_LINE_STATE (DTR | RTS)
        byte[] lineCoding = new byte[]{
                (byte) (115200 & 0xFF),
                (byte) ((115200 >> 8) & 0xFF),
                (byte) ((115200 >> 16) & 0xFF),
                (byte) ((115200 >> 24) & 0xFF),
                0, 0, 8
        };
        int commIdx = foundComm != null ? foundComm.getId() : 0;
        conn.controlTransfer(0x21, 0x20, 0, commIdx, lineCoding, lineCoding.length, 1000);
        conn.controlTransfer(0x21, 0x22, 0x0003, commIdx, null, 0, 1000);

        this.usbConn = conn;
        this.commIface = foundComm;
        this.dataIface = foundData;
        this.epIn = foundIn;
        this.epOut = foundOut;
        this.open = true;
        synchronized (streamLock) { streamBuf = new byte[0]; }

        usbReadThread = new Thread(this::usbReadLoop, "ROTP-USB-Reader");
        usbReadThread.setPriority(Thread.MAX_PRIORITY);
        usbReadThread.start();

        // Handshake with Tactrix OpenPort 2.0 (atz + ata + ati + atr 16)
        try {
            byte[] crlf = "\r\n\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            for (int attempt = 0; attempt < 3; attempt++) {
                rawWrite(crlf);
                Thread.sleep(150 + attempt * 100);
                try {
                    cmd("atz", new byte[0], 1400);
                    cmd("ata", new byte[0], 1400);
                    break;
                } catch (Exception e) {
                    lastError = e.getMessage();
                }
            }
            rawWrite("ati\r\n".getBytes(StandardCharsets.US_ASCII));
            Thread.sleep(160);
            synchronized (unnumberedReplies) {
                while (!unnumberedReplies.isEmpty()) {
                    String line = unnumberedReplies.pollFirst();
                    if (line != null && line.startsWith("ari")) {
                        fwVersion = line.substring(3).trim();
                    }
                }
            }
            readVbatt();
            listener.onDriverLog("Tactrix USB-OTG conectado! FW=" + fwVersion + " | VBATT=" + String.format("%.2fV", vbattMv / 1000.0));
            return true;
        } catch (Exception e) {
            lastError = "Falha no handshake Tactrix: " + e.getMessage();
            listener.onDriverLog("ERRO USB Tactrix: " + lastError);
            closePhysicalUsbOnly();
            return false;
        }
    }

    public synchronized void closePhysicalUsbOnly() {
        open = false;
        UsbDeviceConnection c = usbConn;
        usbConn = null;
        if (c != null) {
            try { if (dataIface != null) c.releaseInterface(dataIface); } catch (Exception ignored) {}
            try { if (commIface != null) c.releaseInterface(commIface); } catch (Exception ignored) {}
            try { c.close(); } catch (Exception ignored) {}
        }
        dataIface = null;
        commIface = null;
        epIn = null;
        epOut = null;
        udsSessionMode = 0x01;
    }

    public void shutdown() {
        alive = false;
        closePhysicalUsbOnly();
    }

    private void usbReadLoop() {
        byte[] buf = new byte[16384];
        while (open && !simulated) {
            UsbDeviceConnection c = usbConn;
            UsbEndpoint in = epIn;
            if (c == null || in == null) break;
            int n = c.bulkTransfer(in, buf, buf.length, 250);
            if (n > 0) {
                feedWireBytes(buf, 0, n);
            } else if (n < 0) {
                // -1 is normal timeout on Android bulkTransfer when bus is quiet
                if (!open) break;
            }
        }
    }

    private void rawWrite(byte[] data) throws Exception {
        if (simulated) {
            handleSimulatedHostWrite(data);
            return;
        }
        UsbDeviceConnection c = usbConn;
        UsbEndpoint out = epOut;
        if (c == null || out == null || !open) throw new IllegalStateException("Porta USB Tactrix fechada");
        synchronized (cmdWriteLock) {
            int off = 0;
            while (off < data.length) {
                int chunk = Math.min(data.length - off, 4096);
                byte[] slice = (off == 0 && chunk == data.length) ? data : Arrays.copyOfRange(data, off, off + chunk);
                int written = c.bulkTransfer(out, slice, slice.length, 2500);
                if (written < 0) throw new IllegalStateException("USB bulkTransfer OUT falhou (" + written + ")");
                off += written;
            }
        }
    }

    private String cmd(String line, byte[] payload, int timeoutMs) throws Exception {
        int seq;
        synchronized (this) {
            seq = seqNum;
            seqNum = (seqNum % 9000) + 1;
        }
        byte[] hdr = (line + " " + seq + "\r\n").getBytes(StandardCharsets.US_ASCII);
        byte[] pkt = new byte[hdr.length + payload.length];
        System.arraycopy(hdr, 0, pkt, 0, hdr.length);
        if (payload.length > 0) System.arraycopy(payload, 0, pkt, hdr.length, payload.length);

        CompletableFuture<String> fut = new CompletableFuture<>();
        asciiWaiters.put(seq, fut);
        try {
            rawWrite(pkt);
            String reply = fut.get(timeoutMs, TimeUnit.MILLISECONDS);
            if (reply.startsWith("are")) {
                throw new IllegalStateException("Erro Tactrix: " + reply);
            }
            return reply;
        } finally {
            asciiWaiters.remove(seq);
        }
    }

    private void feedWireBytes(byte[] data, int off, int len) {
        synchronized (streamLock) {
            byte[] merged = new byte[streamBuf.length + len];
            System.arraycopy(streamBuf, 0, merged, 0, streamBuf.length);
            System.arraycopy(data, off, merged, streamBuf.length, len);
            streamBuf = parseStream(merged);
        }
    }

    private byte[] parseStream(byte[] buf) {
        int pos = 0;
        while (true) {
            int idx = -1;
            for (int i = pos; i < buf.length - 1; i++) {
                if (buf[i] == 0x61 && buf[i + 1] == 0x72) { // "ar"
                    idx = i;
                    break;
                }
            }
            if (idx < 0) {
                int keep = (buf.length > pos && buf[buf.length - 1] == 0x61) ? 1 : 0;
                return keep == 1 ? new byte[]{0x61} : new byte[0];
            }
            pos = idx;
            if (buf.length - pos < 3) return Arrays.copyOfRange(buf, pos, buf.length);

            int chByte = buf[pos + 2] & 0xFF;
            if (chByte >= 0x30 && chByte <= 0x39) {
                if (buf.length - pos < 4) return Arrays.copyOfRange(buf, pos, buf.length);
                int n = buf[pos + 3] & 0xFF;
                if (buf.length - pos < 4 + n) return Arrays.copyOfRange(buf, pos, buf.length);
                int status = buf[pos + 4] & 0xFF;
                byte[] body = Arrays.copyOfRange(buf, pos + 5, pos + 4 + n);
                pos += 4 + n;
                onBinaryFrame(chByte - 0x30, status, body);
            } else {
                int crlf = -1;
                for (int j = pos; j < buf.length - 1; j++) {
                    if (buf[j] == 0x0D && buf[j + 1] == 0x0A) {
                        crlf = j;
                        break;
                    }
                }
                if (crlf < 0) return Arrays.copyOfRange(buf, pos, buf.length);
                String line = new String(buf, pos, crlf - pos, StandardCharsets.US_ASCII).trim();
                pos = crlf + 2;
                onAsciiReply(line);
            }
        }
    }

    private void onAsciiReply(String line) {
        if (line.startsWith("ari")) {
            synchronized (unnumberedReplies) { unnumberedReplies.addLast(line); }
            return;
        }
        String[] parts = line.split("\\s+");
        if (parts.length == 0) return;
        try {
            int seq = Integer.parseInt(parts[parts.length - 1]);
            CompletableFuture<String> fut = asciiWaiters.remove(seq);
            if (fut != null) fut.complete(line);
        } catch (NumberFormatException ignored) { }
    }

    private static int readBe32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static long readLe32Unsigned(byte[] b, int off) {
        return ((long) (b[off] & 0xFF))
                | (((long) (b[off + 1] & 0xFF)) << 8)
                | (((long) (b[off + 2] & 0xFF)) << 16)
                | (((long) (b[off + 3] & 0xFF)) << 24);
    }

    private void onBinaryFrame(int ch, int status, byte[] body) {
        if (body.length < 8) return;
        long ts = readBe32(body, 0) & 0xFFFFFFFFL;
        byte[] canIdRaw = Arrays.copyOfRange(body, 4, 8);
        int canId = readBe32(body, 4) & 0x1FFFFFFF;
        byte[] data = Arrays.copyOfRange(body, 8, body.length);

        lastBusActivityMs = System.currentTimeMillis();

        if ((status & (ST_TXIND | ST_LOOPBACK)) != 0) {
            if (!inCcpChunk && (loopback[ch] != 0 || loopback[activeCh] != 0)) {
                byte[] full = concat(canIdRaw, data);
                enqueueRx(ch, ch == CH_CAN ? lastTxProto : CH_ISO15765, 1, ts, full);
            }
            return;
        }

        rxFrames++;
        bytesTransferred += data.length;

        if (ch == CH_CAN) {
            if (inCcpChunk && canId == 0x6A1) {
                synchronized (rxLock) {
                    ccpDtoQueue.addLast(data);
                    rxLock.notifyAll();
                }
                return;
            }
            enqueueRx(CH_CAN, CH_CAN, 0, ts, concat(canIdRaw, data));
        } else if (ch == CH_ISO15765) {
            if ((status & ST_START) != 0 && (status & ST_END) == 0) {
                // F-12: Preserve initial payload bytes if ST_START carries data (avoid dropping chunks > 246 B)
                ByteArrayOutputStream part = new ByteArrayOutputStream(256);
                if (data.length > 0) {
                    part.write(data, 0, data.length);
                }
                isoPartial.put(canId, part);
                enqueueRx(CH_ISO15765, CH_ISO15765, 2, ts, canIdRaw);
                return;
            }
            ByteArrayOutputStream part = isoPartial.get(canId);
            if (part == null) {
                if ((status & ST_END) != 0 || status == 0) {
                    if (suppressNext7E && canId == 0x7E8 && data.length >= 1 && (data[0] & 0xFF) == 0x7E) {
                        suppressNext7E = false;
                        return;
                    }
                    // F-12: Track NRC 0x78 ResponsePending to pause autonomous TesterPresent during long Erase/Routine ops
                    if (canId == 0x7E8 && data.length >= 3 && (data[0] & 0xFF) == 0x7F && (data[2] & 0xFF) == 0x78) {
                        longUdsOpUntilMs = System.currentTimeMillis() + 6000L;
                    } else if (canId == 0x7E8) {
                        longUdsOpUntilMs = 0L;
                    }
                    enqueueRx(CH_ISO15765, CH_ISO15765, 0, ts, concat(canIdRaw, data));
                }
                return;
            }
            part.write(data, 0, data.length);
            if ((status & ST_END) != 0) {
                isoPartial.remove(canId);
                if (canId == 0x7E8) longUdsOpUntilMs = 0L;
                enqueueRx(CH_ISO15765, CH_ISO15765, 0, ts, concat(canIdRaw, part.toByteArray()));
            }
        }
    }

    private void enqueueRx(int targetCh, int proto, int rxStatus, long ts, byte[] full) {
        try {
            JSONObject obj = new JSONObject();
            obj.put("ProtocolID", proto);
            obj.put("RxStatus", rxStatus);
            obj.put("TxFlags", 0);
            obj.put("Timestamp", ts);
            obj.put("ExtraDataIndex", full.length);
            obj.put("DataB64", Base64.encodeToString(full, Base64.NO_WRAP));
            synchronized (rxLock) {
                // F-12: Route per physical/logical channel instead of overwriting a single global queue
                ArrayDeque<JSONObject> q = (targetCh == CH_CAN) ? rxQueue5 : rxQueue6;
                q.addLast(obj);
                rxLock.notifyAll();
            }
        } catch (Exception ignored) { }
    }

    public int readVbatt() {
        if (!open || inCcpChunk) return vbattMv;
        if (simulated) return vbattMv;
        try {
            String r = cmd("atr 16", new byte[0], 1200);
            String[] p = r.split("\\s+");
            if (p.length >= 3 && "arr".equals(p[0])) {
                int mv = Integer.parseInt(p[2]);
                // NB-05: Fail closed — accept 0 mV / <= 5000 mV when OBD-II is unplugged!
                if (mv >= 0) vbattMv = mv;
                return vbattMv;
            }
        } catch (Exception ignored) { }
        vbattMv = 0;
        return 0;
    }

    private void keepAliveLoop() {
        while (alive) {
            try {
                Thread.sleep(400);
                if (!open || inCcpChunk) continue;
                if (udsSessionMode == 0x02 || udsSessionMode == 0x03) {
                    long now = System.currentTimeMillis();
                    // F-12: Do not inject TesterPresent during in-flight long UDS services (0x31 Erase / NRC 0x78)
                    if (now < longUdsOpUntilMs) continue;
                    long idle = now - lastBusActivityMs;
                    long threshold = wsLinkAlive ? 2000L : 1400L;
                    if (idle > threshold) {
                        lastBusActivityMs = now;
                        try {
                            if (kwpProgrammingMode) {
                                // Bosch ME17.9.2 KWP2000 TesterPresent (0x3E) — absorb our own 0x7E reply
                                suppressNext7E = true;
                                byte[] tp = new byte[]{0x00, 0x00, 0x07, (byte) 0xE0, 0x3E};
                                cmd("att6 5 " + ISO15765_FRAME_PAD + " 500000", tp, 800);
                            } else {
                                // UDS TesterPresent with suppressPosRspMsgIndicationBit (0x3E 0x80)
                                byte[] tp = new byte[]{0x00, 0x00, 0x07, (byte) 0xE0, 0x3E, (byte) 0x80};
                                cmd("att6 6 " + ISO15765_FRAME_PAD + " 500000", tp, 800);
                            }
                            keepAlivesInjected++;
                        } catch (Exception ignored) { }
                    }
                }
            } catch (InterruptedException ignored) {
                break;
            }
        }
    }

    public JSONObject handleRpc(JSONObject req) {
        JSONObject resp = new JSONObject();
        try {
            String op = req.optString("op", "");
            switch (op) {
                case "enable_sim_ecu":
                case "enable_simulator":
                    enableSimulator();
                    resp.put("status", STATUS_NOERROR);
                    resp.put("fw", fwVersion);
                    resp.put("simulated", true);
                    return resp;

                case "open":
                    if (open && !simulated) {
                        try { cmd("ata", new byte[0], 1000); } catch (Exception ignored) {}
                    }
                    resp.put("status", open ? STATUS_NOERROR : ERR_DEVICE_NOT_CONNECTED);
                    resp.put("device_id", 1);
                    return resp;

                case "close":
                    if (open && !simulated) {
                        for (int c : new int[]{6, 5}) {
                            try { cmd("atc" + c, new byte[0], 400); } catch (Exception ignored) {}
                        }
                    }
                    openChannels.clear();
                    filterMap.clear();
                    fcTxIds.clear();
                    fcTxIdCounts.clear();
                    isoPartial.clear();
                    nextFilterId = 1;
                    longUdsOpUntilMs = 0L;
                    udsSessionMode = 0x01;
                    resp.put("status", STATUS_NOERROR);
                    return resp;

                case "version":
                    resp.put("status", STATUS_NOERROR);
                    resp.put("fw", fwVersion);
                    resp.put("dll", "1.10.0000 ROTP-Android-Edge");
                    resp.put("api", "04.04");
                    return resp;

                case "last_error":
                    resp.put("status", STATUS_NOERROR);
                    resp.put("error", lastError);
                    return resp;

                case "connect": {
                    if (!open) {
                        resp.put("status", ERR_DEVICE_NOT_CONNECTED);
                        resp.put("channel_id", 0);
                        return resp;
                    }
                    int proto = req.optInt("protocol", CH_ISO15765);
                    int flags = req.optInt("flags", 0);
                    int baud = req.optInt("baud", 500000);
                    int ch = (proto == CH_ISO15765) ? CH_ISO15765 : ((proto == CH_CAN) ? CH_CAN : proto);
                    activeCh = ch;
                    lastTxProto = ch;
                    // F-12: Re-open ONLY the requested channel so concurrent J2534 CAN + ISO15765 channels coexist
                    if (ch == CH_ISO15765) {
                        fcTxIds.clear();
                        fcTxIdCounts.clear();
                        isoPartial.clear();
                        synchronized (rxLock) { rxQueue6.clear(); }
                        try { cmd("atc6", new byte[0], 400); } catch (Exception ignored) {}
                        cmd("ato6 " + flags + " " + baud + " 0", new byte[0], 2000);
                        openChannels.add(CH_ISO15765);
                        if (!openChannels.contains(CH_CAN)) {
                            cmd("ato5 " + flags + " " + baud + " 0", new byte[0], 2000);
                            openChannels.add(CH_CAN);
                        }
                    } else {
                        synchronized (rxLock) {
                            rxQueue5.clear();
                            ccpDtoQueue.clear();
                        }
                        try { cmd("atc" + ch, new byte[0], 400); } catch (Exception ignored) {}
                        cmd("ato" + ch + " " + flags + " " + baud + " 0", new byte[0], 2000);
                        openChannels.add(ch);
                    }
                    resp.put("status", STATUS_NOERROR);
                    resp.put("channel_id", ch);
                    return resp;
                }

                case "disconnect": {
                    int ch = req.optInt("channel_id", -1);
                    if (ch == CH_CAN || ch == CH_ISO15765) {
                        if (open) {
                            try { cmd("atc" + ch, new byte[0], 400); } catch (Exception ignored) {}
                        }
                        openChannels.remove(ch);
                        if (ch == CH_ISO15765) {
                            fcTxIds.clear();
                            fcTxIdCounts.clear();
                            isoPartial.clear();
                            udsSessionMode = 0x01;
                            longUdsOpUntilMs = 0L;
                        }
                        for (Map.Entry<Integer, FilterRecord> e : filterMap.entrySet()) {
                            if (e.getValue().hwCh == ch) filterMap.remove(e.getKey());
                        }
                    } else {
                        if (open) {
                            for (int c : new int[]{6, 5}) {
                                try { cmd("atc" + c, new byte[0], 400); } catch (Exception ignored) {}
                            }
                        }
                        openChannels.clear();
                        filterMap.clear();
                        fcTxIds.clear();
                        fcTxIdCounts.clear();
                        isoPartial.clear();
                        udsSessionMode = 0x01;
                        longUdsOpUntilMs = 0L;
                    }
                    resp.put("status", STATUS_NOERROR);
                    return resp;
                }

                case "start_filter": {
                    int reqCh = req.optInt("channel_id", activeCh);
                    int fType = req.optInt("filter_type", 3);
                    byte[] m4 = pad4(Base64.decode(req.optString("mask", ""), Base64.DEFAULT));
                    byte[] p4 = pad4(Base64.decode(req.optString("pattern", ""), Base64.DEFAULT));
                    int fid = nextFilterId++;
                    int hwCh;
                    Integer fcTxId = null;
                    String arfReply;
                    if (fType == 3) {
                        hwCh = CH_ISO15765;
                        byte[] f4 = pad4(Base64.decode(req.optString("flow_control", ""), Base64.DEFAULT));
                        int txId = readBe32(f4, 0) & 0x1FFFFFFF;
                        fcTxId = txId;
                        fcTxIds.add(txId);
                        fcTxIdCounts.merge(txId, 1, Integer::sum);
                        byte[] pay = new byte[12];
                        System.arraycopy(m4, 0, pay, 0, 4);
                        System.arraycopy(p4, 0, pay, 4, 4);
                        System.arraycopy(f4, 0, pay, 8, 4);
                        arfReply = cmd("atf6 3 " + ISO15765_FRAME_PAD + " 4", pay, 1500);
                    } else {
                        hwCh = (reqCh == CH_ISO15765) ? CH_ISO15765 : CH_CAN;
                        byte[] pay = new byte[8];
                        System.arraycopy(m4, 0, pay, 0, 4);
                        System.arraycopy(p4, 0, pay, 4, 4);
                        arfReply = cmd("atf" + hwCh + " " + fType + " 0 4", pay, 1500);
                    }
                    // F-12: Parse actual Tactrix hardware filter ID from "arf <hwId> <seq>"
                    int hwFilterId = fid;
                    if (arfReply != null) {
                        String[] parts = arfReply.trim().split("\\s+");
                        if (parts.length >= 2 && "arf".equals(parts[0])) {
                            try { hwFilterId = Integer.parseInt(parts[1]); } catch (NumberFormatException ignored) {}
                        }
                    }
                    filterMap.put(fid, new FilterRecord(hwCh, hwFilterId, fcTxId));
                    resp.put("status", STATUS_NOERROR);
                    resp.put("filter_id", fid);
                    return resp;
                }

                case "stop_filter": {
                    int reqCh = req.optInt("channel_id", CH_ISO15765);
                    int fid = req.optInt("filter_id", -1);
                    FilterRecord rec = filterMap.remove(fid);
                    if (rec != null) {
                        if (rec.fcTxId != null) {
                            Integer remCount = fcTxIdCounts.compute(rec.fcTxId, (k, v) -> (v == null || v <= 1) ? null : v - 1);
                            if (remCount == null) fcTxIds.remove(rec.fcTxId);
                        }
                        if (!simulated && open) {
                            try { cmd("atf" + rec.hwCh + " 0 " + rec.hwFilterId, new byte[0], 800); } catch (Exception ignored) {}
                        }
                    } else if (!simulated && open && fid >= 0) {
                        try { cmd("atf" + reqCh + " 0 " + fid, new byte[0], 800); } catch (Exception ignored) {}
                    }
                    resp.put("status", STATUS_NOERROR);
                    return resp;
                }

                case "write_msgs":
                    return handleWriteMsgs(req);

                case "read_msgs":
                    return handleReadMsgs(req);

                case "ccp_read_chunk":
                    return handleCcpReadChunk(req);

                case "ioctl": {
                    int ioctlId = req.optInt("ioctl_id", 0);
                    int ch = req.optInt("channel_id", CH_ISO15765);
                    if (ioctlId == 0x03) {
                        int mv = readVbatt();
                        resp.put("status", STATUS_NOERROR);
                        resp.put("vbatt_mv", mv);
                        return resp;
                    }
                    if (ioctlId == 0x08 || ioctlId == 0x07) {
                        synchronized (rxLock) { rxQueue5.clear(); rxQueue6.clear(); }
                    } else if (ioctlId == 0x02) {
                        JSONArray cfgs = req.optJSONArray("configs");
                        if (cfgs != null) {
                            for (int i = 0; i < cfgs.length(); i++) {
                                JSONObject c = cfgs.optJSONObject(i);
                                if (c != null && c.optInt("param", -1) == 0x03 && ch >= 0 && ch < loopback.length) {
                                    loopback[ch] = c.optInt("val", 0);
                                }
                            }
                        }
                    }
                    resp.put("status", STATUS_NOERROR);
                    return resp;
                }

                default:
                    resp.put("status", STATUS_NOERROR);
                    return resp;
            }
        } catch (Exception e) {
            lastError = e.getMessage() != null ? e.getMessage() : e.toString();
            try {
                resp.put("status", ERR_FAILED);
                resp.put("error", lastError);
            } catch (Exception ignored) {}
            return resp;
        }
    }

    private JSONObject handleWriteMsgs(JSONObject req) throws Exception {
        JSONObject resp = new JSONObject();
        if (!open) {
            resp.put("status", ERR_DEVICE_NOT_CONNECTED);
            resp.put("sent", 0);
            return resp;
        }
        int ch = req.optInt("channel_id", CH_ISO15765);
        int timeoutMs = req.optInt("timeout", 1500);
        boolean hasTopCrc = req.has("crc32") && !req.isNull("crc32");
        long topExpectedCrc = hasTopCrc ? (req.optLong("crc32", 0L) & 0xFFFFFFFFL) : -1L;
        JSONArray msgs = req.optJSONArray("msgs");
        int sent = 0;

        if (msgs != null && msgs.length() > 0) {
            byte[][] decodedBatch = new byte[msgs.length()][];
            try {
                // Phase 1: Atomic CRC32 verification across EVERY message before touching the CAN bus!
                for (int i = 0; i < msgs.length(); i++) {
                    JSONObject m = msgs.getJSONObject(i);
                    byte[] raw = Base64.decode(m.optString("DataB64", ""), Base64.DEFAULT);
                    decodedBatch[i] = raw;
                    boolean checkThis = (m.has("crc32") && !m.isNull("crc32")) || (hasTopCrc && i == 0);
                    if (checkThis) {
                        long expected = (m.has("crc32") && !m.isNull("crc32"))
                                ? (m.optLong("crc32", 0L) & 0xFFFFFFFFL)
                                : topExpectedCrc;
                        CRC32 crc = new CRC32();
                        crc.update(raw);
                        long actual = crc.getValue() & 0xFFFFFFFFL;
                        if (actual != expected) {
                            crcErrorsBlocked++;
                            lastError = String.format("BLOQUEIO ATOMIC CRC32 [msg %d]: esperado 0x%08X, recebido 0x%08X", i, expected, actual);
                            listener.onDriverLog(lastError);
                            resp.put("status", ERR_CRC_MISMATCH);
                            resp.put("sent", 0);
                            resp.put("error", lastError);
                            return resp;
                        }
                        flashBlocksVerified++;
                    }
                }

                // Phase 2: Transmit verified batch
                for (int i = 0; i < msgs.length(); i++) {
                    JSONObject m = msgs.getJSONObject(i);
                    byte[] raw = decodedBatch[i];
                    int proto = m.optInt("ProtocolID", ch);
                    int txFlags = m.optInt("TxFlags", 0);
                    lastTxProto = proto;
                    int canId = raw.length >= 4 ? (readBe32(raw, 0) & 0x1FFFFFFF) : 0;

                    if (raw.length >= 5) {
                        int sid = raw[4] & 0xFF;
                        if (canId == 0x7E0 && sid == 0x10 && raw.length >= 6) {
                            int subRaw = raw[5] & 0xFF;
                            if (subRaw == 0x85 || subRaw == 0x86 || subRaw == 0x87 || subRaw == 0x92) {
                                kwpProgrammingMode = true;
                                udsSessionMode = 0x02;
                            } else if (subRaw == 0x81 || subRaw == 0x01) {
                                kwpProgrammingMode = false;
                                udsSessionMode = 0x01;
                            } else {
                                kwpProgrammingMode = false;
                                udsSessionMode = subRaw & 0x7F;
                            }
                        } else if (canId == 0x7E0 && (sid == 0x34 || sid == 0x36)) {
                            if (udsSessionMode == 0x01) udsSessionMode = 0x02;
                        } else if (canId == 0x7E0 && sid == 0x31) {
                            // F-12: Pause TesterPresent while Flash Erase / RoutineControl executes
                            longUdsOpUntilMs = System.currentTimeMillis() + 4500L;
                        } else if (canId == 0x7E0 && sid == 0x11) {
                            udsSessionMode = 0x01;
                            kwpProgrammingMode = false;
                            longUdsOpUntilMs = 0L;
                        }
                        if (canId == 0x6A0 && raw.length >= 12 && sid == 0x02) {
                            long addr = readLe32Unsigned(raw, 8);
                            ecuMta = addr;
                            clientMta = addr;
                        }
                    }

                    boolean isIsoTp = (ch == CH_ISO15765 && fcTxIds.contains(canId) && proto == CH_ISO15765);
                    int hwCh = isIsoTp ? CH_ISO15765 : CH_CAN;
                    int cableFlags = isIsoTp ? (txFlags | ISO15765_FRAME_PAD) : (txFlags & ~ISO15765_FRAME_PAD);
                    long tUs = timeoutMs > 0 ? Math.max(1000000L, timeoutMs * 1000L) : 2500000L;

                    lastBusActivityMs = System.currentTimeMillis();
                    cmd("att" + hwCh + " " + raw.length + " " + cableFlags + " " + tUs, raw, Math.max(5000, timeoutMs + 2500));
                    sent++;
                    txFrames++;
                    bytesTransferred += Math.max(0, raw.length - 4);
                }
            } finally {
                // Ephemeral RAM Zeroization across entire batch
                for (byte[] buf : decodedBatch) {
                    if (buf != null) Arrays.fill(buf, (byte) 0);
                }
            }
        }
        resp.put("status", STATUS_NOERROR);
        resp.put("sent", sent);
        return resp;
    }

    private JSONObject handleReadMsgs(JSONObject req) throws Exception {
        JSONObject resp = new JSONObject();
        int ch = req.optInt("channel_id", activeCh);
        int maxMsgs = req.optInt("max_msgs", 1);
        int timeoutMs = req.optInt("timeout", 1000);
        JSONArray out = new JSONArray();
        long deadline = System.currentTimeMillis() + timeoutMs;

        synchronized (rxLock) {
            ArrayDeque<JSONObject> q = (ch == CH_CAN) ? rxQueue5 : rxQueue6;
            while (out.length() < maxMsgs) {
                if (!q.isEmpty()) {
                    JSONObject item = q.pollFirst();
                    out.put(item);
                    if (item.optInt("RxStatus", 0) == 0 && q.isEmpty()) break;
                    continue;
                }
                long rem = deadline - System.currentTimeMillis();
                if (rem <= 0) break;
                try { rxLock.wait(Math.min(rem, 45)); } catch (InterruptedException ignored) { break; }
            }
        }
        resp.put("status", out.length() == 0 ? ERR_BUFFER_EMPTY : STATUS_NOERROR);
        resp.put("msgs", out);
        return resp;
    }

    private JSONObject handleCcpReadChunk(JSONObject req) throws Exception {
        JSONObject resp = new JSONObject();
        int proto = req.optInt("proto", CH_CAN);
        int ctr = req.optInt("ctr", 1) & 0xFF;
        int reqSize = req.optInt("size", 5);
        int maxBytes = req.optInt("max_bytes", 2500);

        lastTxProto = proto;
        synchronized (rxLock) { ccpDtoQueue.clear(); }
        inCcpChunk = true;
        try {
            int nFrames = 1;
            int frameSize = Math.min(5, Math.max(1, reqSize));
            if (clientMta >= 0 && frameSize == 5) {
                long next4k = ((clientMta / 0x1000L) + 1L) * 0x1000L;
                long rem = next4k - clientMta;
                if (rem >= 5) {
                    nFrames = (int) Math.min(maxBytes / 5, rem / 5);
                }
            } else if (simulated && maxBytes >= 5) {
                nFrames = Math.min(maxBytes / frameSize, 104);
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream(nFrames * frameSize);
            int curCtr = ctr;
            for (int i = 0; i < nFrames; i++) {
                byte[] raw12 = new byte[]{0x00, 0x00, 0x06, (byte) 0xA0, 0x04, (byte) curCtr, (byte) frameSize, 0, 0, 0, 0, 0};
                cmd("att5 12 0 100000", raw12, 1500);
                byte[] dto = waitCcpDto(1500);
                if (dto == null || dto.length < 8 || (dto[0] & 0xFF) != 0xFF || dto[1] != 0x00) {
                    throw new IllegalStateException("CCP DTO erro/timeout");
                }
                out.write(dto, 3, frameSize);
                if (clientMta >= 0) clientMta += frameSize;
                if (ecuMta >= 0) ecuMta += frameSize;
                curCtr = (curCtr + 1) & 0xFF;
            }

            byte[] finalBytes = out.toByteArray();
            String b64 = Base64.encodeToString(finalBytes, Base64.NO_WRAP);
            resp.put("status", STATUS_NOERROR);
            resp.put("DataB64", b64);
            resp.put("frames_batched", nFrames);
            return resp;
        } catch (Exception e) {
            // NB-11: Invalidate cached MTA pointers on mid-batch CCP failure so caller re-syncs SET_MTA
            ecuMta = -1;
            clientMta = -1;
            lastError = e.getMessage();
            resp.put("status", ERR_TIMEOUT);
            resp.put("DataB64", "");
            return resp;
        } finally {
            inCcpChunk = false;
        }
    }

    private byte[] waitCcpDto(long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (rxLock) {
            while (ccpDtoQueue.isEmpty()) {
                long rem = deadline - System.currentTimeMillis();
                if (rem <= 0) return null;
                try { rxLock.wait(Math.min(rem, 40)); } catch (InterruptedException ignored) { return null; }
            }
            return ccpDtoQueue.pollFirst();
        }
    }

    // =========================================================================
    // Built-in Virtual Bosch ME(G)17.9.2 ECU Simulator (Zero-Risk Testing)
    // =========================================================================
    private void handleSimulatedHostWrite(byte[] pkt) {
        int crlf = -1;
        for (int i = 0; i < pkt.length - 1; i++) {
            if (pkt[i] == 0x0D && pkt[i + 1] == 0x0A) { crlf = i; break; }
        }
        if (crlf < 0) return;
        String line = new String(pkt, 0, crlf, StandardCharsets.US_ASCII).trim();
        byte[] payload = (crlf + 2 < pkt.length) ? Arrays.copyOfRange(pkt, crlf + 2, pkt.length) : new byte[0];

        if ("ati".equals(line)) {
            sendSimAscii("ari " + fwVersion);
            return;
        }
        String[] parts = line.split("\\s+");
        if (parts.length < 2) return;
        String verb = parts[0];
        String seq = parts[parts.length - 1];

        if ("atr".equals(verb) && parts.length >= 3 && "16".equals(parts[1])) {
            sendSimAscii("arr 16 " + vbattMv + " " + seq);
            return;
        }
        if ("atf5".equals(verb) || "atf6".equals(verb)) {
            sendSimAscii("arf 1 " + seq);
            return;
        }
        if ("att5".equals(verb) || "att6".equals(verb)) {
            sendSimAscii("art " + seq);
            handleSimCanTx(payload);
            return;
        }
        sendSimAscii("aro " + seq);
    }

    private void handleSimCanTx(byte[] raw) {
        if (raw.length < 5) return;
        int canId = readBe32(raw, 0) & 0x1FFFFFFF;
        byte[] pdu = Arrays.copyOfRange(raw, 4, raw.length);

        // CCP 0x6A0 -> 0x6A1
        if (canId == 0x6A0 && pdu.length >= 8) {
            int ccpCmd = pdu[0] & 0xFF;
            byte ctr = pdu[1];
            byte[] dto = new byte[8];
            dto[0] = (byte) 0xFF;
            dto[1] = 0x00;
            dto[2] = ctr;
            if (ccpCmd == 0x02) {
                simCcpMta = readLe32Unsigned(pdu, 4);
            } else if (ccpCmd == 0x04) {
                int n = Math.min(5, pdu[2] & 0xFF);
                int off = (int) ((simCcpMta - 0x80040000L) & (simFlash.length - 1));
                for (int i = 0; i < n; i++) dto[3 + i] = simFlash[(off + i) % simFlash.length];
                simCcpMta += n;
            }
            sendSimBinary(CH_CAN, 0, 0x6A1, dto);
            return;
        }

        if (canId != 0x7E0) return;
        int sid = pdu[0] & 0xFF;
        if (sid == 0x3E) {
            int sub = pdu.length > 1 ? (pdu[1] & 0xFF) : 0;
            if ((sub & 0x80) == 0) sendSimIsoTp(0x7E8, new byte[]{0x7E, (byte) (sub & 0x7F)});
        } else if (sid == 0x1A) {
            byte sub = pdu.length > 1 ? pdu[1] : (byte) 0x80;
            byte[] ascii = ("BOSCH_ME17.9.2_" + simCalId).getBytes(StandardCharsets.US_ASCII);
            byte[] r = new byte[2 + ascii.length];
            r[0] = 0x5A; r[1] = sub;
            System.arraycopy(ascii, 0, r, 2, ascii.length);
            sendSimIsoTp(0x7E8, r);
        } else if (sid == 0x10 && pdu.length >= 2) {
            byte sub = (byte) (pdu[1] & 0x7F);
            udsSessionMode = sub;
            sendSimIsoTp(0x7E8, new byte[]{0x50, sub, 0x00, 0x32, 0x01, (byte) 0xF4});
        } else if (sid == 0x27 && pdu.length >= 2) {
            int sub = pdu[1] & 0xFF;
            if (sub == 1 || sub == 3) {
                sendSimIsoTp(0x7E8, new byte[]{0x67, (byte) sub, simSeed[0], simSeed[1], simSeed[2], simSeed[3]});
            } else {
                simUnlocked = true;
                sendSimIsoTp(0x7E8, new byte[]{0x67, (byte) sub});
            }
        } else if (sid == 0x31 && pdu.length >= 4) {
            int rid = ((pdu[2] & 0xFF) << 8) | (pdu[3] & 0xFF);
            if (!simUnlocked) {
                sendSimIsoTp(0x7E8, new byte[]{0x7F, 0x31, 0x33});
            } else if (rid == 0xFF00) {
                Arrays.fill(simFlash, (byte) 0xFF);
                sendSimIsoTp(0x7E8, new byte[]{0x71, pdu[1], (byte) 0xFF, 0x00, 0x00});
            } else if (rid == 0xFF01) {
                simCalId = "GHG-BB0DQSB0C000_STAGE1_E32_V1_SIM";
                sendSimIsoTp(0x7E8, new byte[]{0x71, pdu[1], (byte) 0xFF, 0x01, 0x00, (byte) 0xC0, (byte) 0xFF, (byte) 0xEE, 0x01});
            }
        } else if (sid == 0x34) {
            simDownloadActive = true;
            simDownloadOff = 0;
            sendSimIsoTp(0x7E8, new byte[]{0x74, 0x20, 0x08, 0x00});
        } else if (sid == 0x36 && pdu.length >= 2) {
            if (!simDownloadActive) {
                sendSimIsoTp(0x7E8, new byte[]{0x7F, 0x36, 0x24});
            } else {
                int len = Math.min(pdu.length - 2, simFlash.length - simDownloadOff);
                if (len > 0) {
                    System.arraycopy(pdu, 2, simFlash, simDownloadOff, len);
                    simDownloadOff += len;
                }
                sendSimIsoTp(0x7E8, new byte[]{0x76, pdu[1]});
            }
        } else if (sid == 0x37) {
            simDownloadActive = false;
            sendSimIsoTp(0x7E8, new byte[]{0x77});
        } else if (sid == 0x11) {
            udsSessionMode = 0x01;
            simUnlocked = false;
            sendSimIsoTp(0x7E8, new byte[]{0x51, pdu.length > 1 ? pdu[1] : 1});
        }
    }

    private void sendSimAscii(String line) {
        byte[] b = (line + "\r\n").getBytes(StandardCharsets.US_ASCII);
        feedWireBytes(b, 0, b.length);
    }

    private void sendSimIsoTp(int canId, byte[] pay) {
        sendSimBinary(CH_ISO15765, ST_START | ST_END, canId, pay);
    }

    private void sendSimBinary(int ch, int status, int canId, byte[] data) {
        int n = 1 + 4 + 4 + data.length;
        byte[] pkt = new byte[4 + n];
        pkt[0] = 0x61; pkt[1] = 0x72;
        pkt[2] = (byte) (0x30 + ch);
        pkt[3] = (byte) (n & 0xFF);
        pkt[4] = (byte) (status & 0xFF);
        int ts = (int) (System.nanoTime() / 1000L);
        pkt[5] = (byte) ((ts >> 24) & 0xFF); pkt[6] = (byte) ((ts >> 16) & 0xFF);
        pkt[7] = (byte) ((ts >> 8) & 0xFF);  pkt[8] = (byte) (ts & 0xFF);
        pkt[9] = (byte) ((canId >> 24) & 0xFF); pkt[10] = (byte) ((canId >> 16) & 0xFF);
        pkt[11] = (byte) ((canId >> 8) & 0xFF); pkt[12] = (byte) (canId & 0xFF);
        System.arraycopy(data, 0, pkt, 13, data.length);
        feedWireBytes(pkt, 0, pkt.length);
    }

    private static byte[] pad4(byte[] in) {
        byte[] out = new byte[4];
        System.arraycopy(in, 0, out, 0, Math.min(4, in.length));
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
