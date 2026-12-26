package com.rotp.edge;

import android.util.Base64;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Minimal, zero-dependency RFC 6455 WebSocket client tuned for ultra-low latency LAN telemetry:
 * - TCP_NODELAY = true (disables Nagle buffering)
 * - SO_KEEPALIVE = true
 * - Full support for 126/127 extended payloads (for 2.5 KB CCP/Flash chunks)
 * - Thread-safe sendText() & sendPong()
 */
public final class SimpleWebSocketClient {

    public interface Listener {
        void onOpen();
        void onMessage(String text);
        void onClose(String reason);
    }

    private final String host;
    private final int port;
    private final String path;
    private final boolean useTls;
    private final Listener listener;
    private final SecureRandom rng = new SecureRandom();
    private final Object writeLock = new Object();

    private volatile Socket socket;
    private volatile OutputStream out;
    private volatile boolean closed = false;
    private Thread readThread;

    public SimpleWebSocketClient(String host, int port, String path, Listener listener) {
        this(host, port, path, false, listener);
    }

    public SimpleWebSocketClient(String host, int port, String path, boolean useTls, Listener listener) {
        this.host = host;
        this.port = port;
        this.path = path;
        this.useTls = useTls;
        this.listener = listener;
    }

    public void connect() throws IOException {
        Socket s;
        if (useTls) {
            // F-10: Native wss:// TLS transport with certificate & hostname verification
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            SSLSocket ssl = (SSLSocket) factory.createSocket();
            ssl.setTcpNoDelay(true);
            ssl.setKeepAlive(true);
            ssl.connect(new InetSocketAddress(host, port), 3500);
            ssl.setSoTimeout(5000);
            ssl.startHandshake();
            HostnameVerifier hv = HttpsURLConnection.getDefaultHostnameVerifier();
            if (!hv.verify(host, ssl.getSession())) {
                try { ssl.close(); } catch (Exception ignored) {}
                throw new IOException("TLS hostname verification failed for " + host);
            }
            s = ssl;
        } else {
            s = new Socket();
            s.setTcpNoDelay(true);
            s.setKeepAlive(true);
            s.connect(new InetSocketAddress(host, port), 3500);
            // Bounded read timeout during HTTP 101 handshake so a stalled peer cannot hang forever
            s.setSoTimeout(5000);
        }

        this.socket = s;
        this.out = s.getOutputStream();
        BufferedInputStream in = new BufferedInputStream(s.getInputStream(), 65536);

        byte[] keyBytes = new byte[16];
        rng.nextBytes(keyBytes);
        String wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP);

        String req = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + host + ":" + port + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + wsKey + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        synchronized (writeLock) {
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
        }

        // Read and validate HTTP 101 response + RFC 6455 Sec-WebSocket-Accept
        String statusLine = readAsciiLine(in);
        if (statusLine == null || !statusLine.contains("101")) {
            close("HTTP handshake rejeitado: " + statusLine);
            throw new IOException("WebSocket handshake failed: " + statusLine);
        }
        String receivedAccept = "";
        String hdr;
        while ((hdr = readAsciiLine(in)) != null && hdr.length() > 0) {
            int colon = hdr.indexOf(':');
            if (colon > 0 && hdr.substring(0, colon).trim().equalsIgnoreCase("Sec-WebSocket-Accept")) {
                receivedAccept = hdr.substring(colon + 1).trim();
            }
        }
        String expectedAccept = computeAcceptKey(wsKey);
        if (expectedAccept.isEmpty() || !expectedAccept.equals(receivedAccept)) {
            close("Sec-WebSocket-Accept inválido");
            throw new IOException("WebSocket Sec-WebSocket-Accept mismatch");
        }
        // Switch to blocking read only AFTER verified 101 upgrade
        s.setSoTimeout(0);

        listener.onOpen();

        readThread = new Thread(() -> readLoop(in), "ROTP-WS-Reader");
        readThread.setPriority(Thread.MAX_PRIORITY - 1);
        readThread.start();
    }

    private static String computeAcceptKey(String wsKey) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII));
            return Base64.encodeToString(digest, Base64.NO_WRAP);
        } catch (Exception e) {
            return "";
        }
    }

    private static String readAsciiLine(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(128);
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                byte[] arr = bos.toByteArray();
                int len = arr.length;
                if (len > 0 && arr[len - 1] == '\r') len--;
                return new String(arr, 0, len, StandardCharsets.US_ASCII);
            }
            bos.write(b);
        }
        return bos.size() == 0 ? null : new String(bos.toByteArray(), StandardCharsets.US_ASCII);
    }

    private static void readFully(InputStream in, byte[] buf, int off, int len) throws IOException {
        int pos = 0;
        while (pos < len) {
            int r = in.read(buf, off + pos, len - pos);
            if (r < 0) throw new EOFException("Socket EOF");
            pos += r;
        }
    }

    private void readLoop(InputStream in) {
        String reason = "closed";
        try {
            ByteArrayOutputStream fragBuf = null;
            while (!closed) {
                int b0 = in.read();
                if (b0 < 0) {
                    reason = "EOF";
                    break;
                }
                int b1 = in.read();
                if (b1 < 0) {
                    reason = "EOF";
                    break;
                }
                boolean fin = (b0 & 0x80) != 0;
                int opcode = b0 & 0x0F;
                boolean masked = (b1 & 0x80) != 0;
                long payloadLen = b1 & 0x7F;
                if (payloadLen == 126) {
                    byte[] ext = new byte[2];
                    readFully(in, ext, 0, 2);
                    payloadLen = ((ext[0] & 0xFF) << 8) | (ext[1] & 0xFF);
                } else if (payloadLen == 127) {
                    byte[] ext = new byte[8];
                    readFully(in, ext, 0, 8);
                    payloadLen = 0;
                    for (int i = 0; i < 8; i++) {
                        payloadLen = (payloadLen << 8) | (ext[i] & 0xFF);
                    }
                }
                byte[] maskKey = null;
                if (masked) {
                    maskKey = new byte[4];
                    readFully(in, maskKey, 0, 4);
                }
                if (payloadLen > 8 * 1024 * 1024) {
                    throw new IOException("Frame too large: " + payloadLen);
                }
                byte[] payload = new byte[(int) payloadLen];
                if (payloadLen > 0) {
                    readFully(in, payload, 0, (int) payloadLen);
                    if (masked && maskKey != null) {
                        for (int i = 0; i < payload.length; i++) {
                            payload[i] ^= maskKey[i & 3];
                        }
                    }
                }

                if (opcode == 0x8) {
                    reason = "Server close frame";
                    break;
                } else if (opcode == 0x9) {
                    sendFrame(0xA, payload); // PONG
                } else if (opcode == 0xA) {
                    // PONG ignored
                } else if (opcode == 0x1 || opcode == 0x0) {
                    if (fin && fragBuf == null) {
                        listener.onMessage(new String(payload, StandardCharsets.UTF_8));
                    } else {
                        if (fragBuf == null) fragBuf = new ByteArrayOutputStream(payload.length * 2);
                        fragBuf.write(payload);
                        if (fin) {
                            String msg = new String(fragBuf.toByteArray(), StandardCharsets.UTF_8);
                            fragBuf = null;
                            listener.onMessage(msg);
                        }
                    }
                }
            }
        } catch (Exception e) {
            reason = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
        } finally {
            close(reason);
        }
    }

    public boolean isConnected() {
        Socket s = socket;
        return !closed && s != null && s.isConnected() && !s.isClosed();
    }

    public void sendText(String text) throws IOException {
        sendFrame(0x1, text.getBytes(StandardCharsets.UTF_8));
    }

    public void sendPing() throws IOException {
        sendFrame(0x9, new byte[0]);
    }

    private void sendFrame(int opcode, byte[] payload) throws IOException {
        if (closed || out == null) throw new IOException("WebSocket closed");
        byte[] mask = new byte[4];
        rng.nextBytes(mask);
        int len = payload.length;
        int hdrSize = 2 + (len <= 125 ? 0 : (len <= 65535 ? 2 : 8)) + 4;
        byte[] frame = new byte[hdrSize + len];
        int p = 0;
        frame[p++] = (byte) (0x80 | (opcode & 0x0F));
        if (len <= 125) {
            frame[p++] = (byte) (0x80 | len);
        } else if (len <= 65535) {
            frame[p++] = (byte) (0x80 | 126);
            frame[p++] = (byte) ((len >> 8) & 0xFF);
            frame[p++] = (byte) (len & 0xFF);
        } else {
            frame[p++] = (byte) (0x80 | 127);
            for (int i = 7; i >= 0; i--) {
                frame[p++] = (byte) ((len >>> (8 * i)) & 0xFF);
            }
        }
        System.arraycopy(mask, 0, frame, p, 4);
        p += 4;
        for (int i = 0; i < len; i++) {
            frame[p + i] = (byte) (payload[i] ^ mask[i & 3]);
        }
        synchronized (writeLock) {
            if (closed || out == null) throw new IOException("WebSocket closed");
            out.write(frame);
            out.flush();
        }
    }

    public void close(String reason) {
        if (closed) return;
        closed = true;
        try {
            Socket s = socket;
            if (s != null) s.close();
        } catch (Exception ignored) { }
        listener.onClose(reason);
    }
}
