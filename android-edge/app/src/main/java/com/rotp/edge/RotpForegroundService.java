package com.rotp.edge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Persistent Foreground Service keeping the Tactrix USB-OTG <-> PC ROTP Hub tunnel
 * alive even when the Android Edge screen turns off or Android attempts Doze:
 * - PowerManager.PARTIAL_WAKE_LOCK
 * - WifiManager.WIFI_MODE_FULL_LOW_LATENCY (neutralizes OEM Wi-Fi power-save throttling!)
 * - Exponential auto-reconnect WebSocket (150ms -> 500ms) + 64-entry LRU SeqID cache
 * - Live /api/status polling + /api/control/command dispatcher for MainActivity Cockpit
 */
public final class RotpForegroundService extends Service {

    public static final String ACTION_USB_PERMISSION = "com.rotp.edge.USB_PERMISSION";
    public static final String ACTION_START_ROAD_TEST = "com.rotp.edge.START_ROAD_TEST";
    public static final String ACTION_STOP_ROAD_TEST = "com.rotp.edge.STOP_ROAD_TEST";
    private static final String CHANNEL_ID = "rotp_tunnel_channel";
    private static final int NOTIF_ID = 1792;
    private static final int APPROVAL_NOTIF_ID = 1793;

    public interface UiObserver {
        void onStateUpdated();
    }

    public final class LocalBinder extends Binder {
        public RotpForegroundService getService() { return RotpForegroundService.this; }
    }

    private final IBinder binder = new LocalBinder();
    private final ExecutorService rpcPool = Executors.newSingleThreadExecutor();
    private final ExecutorService cmdPool = Executors.newCachedThreadPool();

    private PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private UsbManager usbManager;
    private TactrixUsbDriver driver;
    private RoadTestLogger roadLogger;

    private volatile SimpleWebSocketClient wsClient;
    private volatile boolean running = false;
    private volatile boolean wsConnected = false;
    private volatile boolean useTls = false;
    private volatile String serverHost = "192.168.1.100";
    private volatile int serverPort = 9254;
    private volatile String authToken = "";
    private volatile int localReconnects = 0;
    private volatile long lastRttMs = -1;
    private volatile String currentHubBootId = "";
    private volatile JSONObject lastServerStatus = null;
    private volatile JSONObject pendingWriteApproval = null;
    private volatile UiObserver observer;

    // F-06: Monotonic tunnel generation counter prevents reconnect storms from stale supervisor threads
    private final AtomicInteger tunnelGen = new AtomicInteger(0);

    private final ArrayDeque<String> localLogs = new ArrayDeque<>();
    private final LinkedHashMap<Integer, JSONObject> seqReplyCache = new LinkedHashMap<Integer, JSONObject>(80, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Integer, JSONObject> eldest) {
            return size() > 64;
        }
    };

    private Thread wsSupervisorThread;
    private Thread statusPollThread;

    // F-13: Private non-exported receiver for custom USB_PERMISSION broadcasts
    private final BroadcastReceiver usbPermReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!ACTION_USB_PERMISSION.equals(intent.getAction())) return;
            UsbDevice dev = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
            boolean granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false);
            if (granted && dev != null
                    && dev.getVendorId() == TactrixUsbDriver.TACTRIX_VID
                    && dev.getProductId() == TactrixUsbDriver.TACTRIX_PID) {
                addLog("Permissão USB-OTG concedida! Abrindo Tactrix OpenPort 2.0...");
                cmdPool.execute(() -> {
                    boolean ok = driver.openPhysicalUsb(usbManager, dev);
                    if (ok) pushTelemetryNow();
                    notifyUi();
                });
            } else {
                addLog("Permissão USB-OTG negada ou dispositivo não é Tactrix OpenPort 2.0.");
                notifyUi();
            }
        }
    };

    // F-13: System USB attach/detach receiver checks EXTRA_DEVICE VID/PID before closing Tactrix
    private final BroadcastReceiver usbSystemReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String act = intent.getAction();
            UsbDevice dev = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
            if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(act)) {
                // NB-07: Never auto-open physical USB while virtual simulator or active flash is running
                JSONObject st = lastServerStatus;
                boolean flashOn = st != null && st.optBoolean("flash_active", false);
                if (driver.isSimulated() || flashOn) {
                    addLog("USB plugado durante simulação/gravação ativa — abertura automática ignorada por segurança.");
                    return;
                }
                if (dev == null || (dev.getVendorId() == TactrixUsbDriver.TACTRIX_VID
                        && dev.getProductId() == TactrixUsbDriver.TACTRIX_PID)) {
                    addLog("Tactrix OpenPort 2.0 plugado! Iniciando conexão USB-OTG...");
                    scanAndConnectUsb();
                }
            } else if (UsbManager.ACTION_USB_DEVICE_DETACHED.equals(act)) {
                // Only tear down physical USB if the detached device IS the Tactrix OpenPort 2.0!
                if (dev != null && (dev.getVendorId() != TactrixUsbDriver.TACTRIX_VID
                        || dev.getProductId() != TactrixUsbDriver.TACTRIX_PID)) {
                    addLog("Outro periférico USB desconectado (ignorado — Tactrix preservado).");
                    return;
                }
                addLog("[WARN] Tactrix OpenPort 2.0 desconectado!");
                if (!driver.isSimulated()) {
                    driver.closePhysicalUsbOnly();
                    pushTelemetryNow();
                    notifyUi();
                }
            }
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        usbManager = (UsbManager) getSystemService(Context.USB_SERVICE);
        driver = new TactrixUsbDriver(msg -> {
            addLog(msg);
            notifyUi();
        });
        roadLogger = new RoadTestLogger(this, driver, new RoadTestLogger.Callback() {
            @Override
            public void onLog(String msg) {
                addLog(msg);
            }
            @Override
            public void onStatusNotification(String summaryLine) {
                updateNotification(summaryLine);
            }
            @Override
            public void onUiUpdate() {
                notifyUi();
            }
        });

        createNotificationChannel();
        acquirePowerAndWifiLocks();

        // F-13: Register custom USB_PERMISSION strictly NOT_EXPORTED; system USB events separately
        IntentFilter permFilter = new IntentFilter(ACTION_USB_PERMISSION);
        IntentFilter sysFilter = new IntentFilter();
        sysFilter.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
        sysFilter.addAction(UsbManager.ACTION_USB_DEVICE_DETACHED);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(usbPermReceiver, permFilter, Context.RECEIVER_NOT_EXPORTED);
            registerReceiver(usbSystemReceiver, sysFilter, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(usbPermReceiver, permFilter);
            registerReceiver(usbSystemReceiver, sysFilter);
        }
        addLog("Serviço ROTP Edge inicializado (WakeLock + WifiLock Low-Latency).");
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Notification notif = buildNotification("ROTP Cockpit ativo — aguardando conexão");
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        } else {
            startForeground(NOTIF_ID, notif);
        }
        String act = intent != null ? intent.getAction() : null;
        if (ACTION_START_ROAD_TEST.equals(act)) {
            startRoadTest();
        } else if (ACTION_STOP_ROAD_TEST.equals(act)) {
            stopRoadTest();
        }
        return START_STICKY;
    }

    @Override
    public void onTimeout(int startId, int fgsType) {
        addLog("[WARN] Android foreground service timeout recebido — encerrando de forma limpa.");
        stopRoadTest();
        stopTunnel();
        stopSelf();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public void onDestroy() {
        stopRoadTest();
        stopTunnel();
        try { unregisterReceiver(usbPermReceiver); } catch (Exception ignored) {}
        try { unregisterReceiver(usbSystemReceiver); } catch (Exception ignored) {}
        driver.shutdown();
        releasePowerAndWifiLocks();
        rpcPool.shutdownNow();
        cmdPool.shutdownNow();
        super.onDestroy();
    }

    public void setUiObserver(UiObserver obs) {
        this.observer = obs;
    }

    public TactrixUsbDriver getDriver() { return driver; }
    public RoadTestLogger getRoadLogger() { return roadLogger; }
    public boolean isRoadTestActive() { return roadLogger != null && roadLogger.isActive(); }

    public synchronized void startRoadTest() {
        if (roadLogger.isActive()) return;
        // Stop PC tunnel while driving offline so there is zero contention on Tactrix USB-OTG
        if (running) stopTunnel();
        if (!driver.isOpen()) scanAndConnectUsb();
        roadLogger.start();
        notifyUi();
    }

    public synchronized void stopRoadTest() {
        if (roadLogger != null && roadLogger.isActive()) {
            roadLogger.stop();
            notifyUi();
        }
    }

    public boolean isRunning() { return running; }
    public boolean isWsConnected() { return wsConnected; }
    public String getServerEndpoint() { return serverHost + ":" + serverPort; }
    public int getLocalReconnects() { return localReconnects; }
    public long getLastRttMs() { return lastRttMs; }
    public JSONObject getLastServerStatus() { return lastServerStatus; }

    public synchronized String getLogsText() {
        StringBuilder sb = new StringBuilder();
        for (String line : localLogs) sb.append(line).append('\n');
        return sb.toString();
    }

    public synchronized void addLog(String msg) {
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        localLogs.addLast("[" + ts + "] " + msg);
        while (localLogs.size() > 60) localLogs.pollFirst();
    }

    private void notifyUi() {
        UiObserver obs = observer;
        if (obs != null) obs.onStateUpdated();
    }

    public void scanAndConnectUsb() {
        UsbDevice dev = TactrixUsbDriver.findTactrixDevice(usbManager);
        if (dev == null) {
            addLog("Nenhum Tactrix USB-OTG detectado. Plugue o cabo ou ative o Simulador.");
            notifyUi();
            return;
        }
        if (usbManager.hasPermission(dev)) {
            addLog("Tactrix encontrado (VID=0x" + Integer.toHexString(dev.getVendorId()) + "). Conectando...");
            cmdPool.execute(() -> {
                boolean ok = driver.openPhysicalUsb(usbManager, dev);
                if (ok) pushTelemetryNow();
                notifyUi();
            });
        } else {
            addLog("Solicitando permissão Android USB-OTG para Tactrix...");
            Intent permIntent = new Intent(ACTION_USB_PERMISSION);
            permIntent.setPackage(getPackageName());
            int flags = Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0;
            PendingIntent pi = PendingIntent.getBroadcast(this, 0, permIntent, flags);
            usbManager.requestPermission(dev, pi);
        }
    }

    public void setSimulatorEnabled(boolean enabled) {
        cmdPool.execute(() -> {
            if (enabled) driver.enableSimulator();
            else driver.disableSimulator();
            pushTelemetryNow();
            notifyUi();
        });
    }

    public synchronized void startTunnel(String hostPort) {
        startTunnel(hostPort, this.authToken);
    }

    public synchronized void startTunnel(String hostPort, String token) {
        // F-10: Parse wss://, https://, ws://, and http:// schemes properly
        String raw = hostPort != null ? hostPort.trim() : "";
        String lower = raw.toLowerCase(Locale.US);
        boolean tls = false;
        String clean = raw;
        if (lower.startsWith("wss://")) {
            tls = true;
            clean = raw.substring(6);
        } else if (lower.startsWith("https://")) {
            tls = true;
            clean = raw.substring(8);
        } else if (lower.startsWith("ws://")) {
            clean = raw.substring(5);
        } else if (lower.startsWith("http://")) {
            clean = raw.substring(7);
        }
        String resolvedToken = token != null ? token.trim() : "";
        int qIdx = clean.indexOf('?');
        if (qIdx >= 0) {
            String query = clean.substring(qIdx + 1);
            clean = clean.substring(0, qIdx);
            if (resolvedToken.isEmpty() && query.contains("token=")) {
                String tail = query.substring(query.indexOf("token=") + 6);
                int amp = tail.indexOf('&');
                resolvedToken = amp >= 0 ? tail.substring(0, amp) : tail;
            }
        }
        int slash = clean.indexOf('/');
        if (slash > 0) clean = clean.substring(0, slash);
        int defaultPort = tls ? 443 : 9254;
        int colon = clean.lastIndexOf(':');
        if (colon > 0 && !clean.endsWith("]")) {
            serverHost = clean.substring(0, colon).trim();
            try { serverPort = Integer.parseInt(clean.substring(colon + 1).trim()); } catch (Exception ignored) { serverPort = defaultPort; }
        } else if (!clean.isEmpty()) {
            serverHost = clean;
            serverPort = defaultPort;
        }
        this.useTls = tls;
        this.authToken = resolvedToken;

        if (running) {
            stopTunnel();
        }
        final int myGen = tunnelGen.incrementAndGet();
        running = true;
        localReconnects = 0;
        addLog("Iniciando túnel resiliente para " + (useTls ? "wss://" : "ws://") + serverHost + ":" + serverPort
                + (authToken.isEmpty() ? "..." : " (auth token ativo)..."));

        wsSupervisorThread = new Thread(() -> wsSupervisorLoop(myGen), "ROTP-WS-Supervisor-" + myGen);
        wsSupervisorThread.start();

        statusPollThread = new Thread(() -> statusPollLoop(myGen), "ROTP-Status-Poller-" + myGen);
        statusPollThread.start();

        notifyUi();
    }

    public synchronized void stopTunnel() {
        // F-06: Bump generation token and interrupt legacy threads so they exit cleanly without reconnect storms
        tunnelGen.incrementAndGet();
        running = false;
        wsConnected = false;
        SimpleWebSocketClient c = wsClient;
        wsClient = null;
        if (c != null) c.close("user_stop");
        Thread wsT = wsSupervisorThread;
        Thread stT = statusPollThread;
        wsSupervisorThread = null;
        statusPollThread = null;
        if (wsT != null) wsT.interrupt();
        if (stT != null) stT.interrupt();
        updateNotification("ROTP Cockpit desconectado");
        notifyUi();
    }

    private void wsSupervisorLoop(final int myGen) {
        long backoffMs = 200;
        boolean everOpened = false;
        while (running && tunnelGen.get() == myGen) {
            try {
                final Object closedSignal = new Object();
                final boolean[] isClosed = new boolean[]{false};

                String wsPath = "/ws/tunnel?kind=android_edge&session=ROTP-SESSION-01";
                if (!authToken.isEmpty()) {
                    wsPath += "&token=" + URLEncoder.encode(authToken, "UTF-8");
                }
                SimpleWebSocketClient client = new SimpleWebSocketClient(
                        serverHost,
                        serverPort,
                        wsPath,
                        useTls,
                        new SimpleWebSocketClient.Listener() {
                            @Override
                            public void onOpen() {
                                if (tunnelGen.get() != myGen) return;
                                wsConnected = true;
                                driver.setWsLinkAlive(true);
                                addLog("WebSocket ROTP conectado em " + (useTls ? "wss://" : "ws://") + serverHost + ":" + serverPort + " (TCP_NODELAY)");
                                pushTelemetryNow();
                                updateNotification("Túnel ROTP conectado (" + serverHost + ")");
                                notifyUi();
                            }

                            @Override
                            public void onMessage(String text) {
                                if (tunnelGen.get() != myGen) return;
                                handleIncomingWsMessage(text);
                            }

                            @Override
                            public void onClose(String reason) {
                                if (tunnelGen.get() == myGen) {
                                    wsConnected = false;
                                    driver.setWsLinkAlive(false);
                                    addLog("WebSocket fechado: " + reason);
                                }
                                synchronized (closedSignal) {
                                    isClosed[0] = true;
                                    closedSignal.notifyAll();
                                }
                                notifyUi();
                            }
                        }
                );

                if (tunnelGen.get() != myGen) break;
                wsClient = client;
                client.connect();
                if (everOpened) localReconnects++;
                everOpened = true;
                backoffMs = 200;

                // Keepalive telemetry loop while socket stays open
                long lastTel = 0;
                long lastPing = 0;
                while (running && tunnelGen.get() == myGen && client.isConnected()) {
                    long now = System.currentTimeMillis();
                    if (now - lastPing >= 1500) {
                        lastPing = now;
                        try {
                            JSONObject p = new JSONObject();
                            p.put("type", "ping");
                            p.put("client_ts", now);
                            client.sendText(p.toString());
                        } catch (Exception e) {
                            client.close("ping_err");
                            break;
                        }
                    }
                    if (now - lastTel >= 1800) {
                        lastTel = now;
                        if (driver.isOpen() && !driver.isSimulated() && driver.udsSessionMode == 1) {
                            driver.readVbatt();
                        }
                        pushTelemetryNow();
                    }
                    synchronized (closedSignal) {
                        if (isClosed[0] || tunnelGen.get() != myGen) break;
                        closedSignal.wait(300);
                    }
                }
                if (tunnelGen.get() != myGen) {
                    client.close("superseded_gen");
                    break;
                }
            } catch (InterruptedException ie) {
                break;
            } catch (Exception e) {
                if (tunnelGen.get() != myGen) break;
                wsConnected = false;
                addLog("Reconectando em " + backoffMs + "ms (" + e.getMessage() + ")");
                notifyUi();
            }

            if (!running || tunnelGen.get() != myGen) break;
            try { Thread.sleep(backoffMs); } catch (InterruptedException ignored) { break; }
            backoffMs = Math.min(1200, backoffMs + 200);
        }
    }

    private void handleIncomingWsMessage(String text) {
        try {
            JSONObject msg = new JSONObject(text);
            String type = msg.optString("type", "");
            if ("pong".equals(type)) {
                long sent = msg.optLong("client_ts", 0);
                if (sent > 0) lastRttMs = Math.max(0, System.currentTimeMillis() - sent);
                return;
            }
            if ("srv_ping".equals(type)) {
                // Instant echo for Agent 1 100-ping Pre-Flight!
                JSONObject pong = new JSONObject();
                pong.put("type", "srv_pong");
                pong.put("ping_id", msg.optString("ping_id", ""));
                pong.put("ts", System.currentTimeMillis());
                SimpleWebSocketClient c = wsClient;
                if (c != null && c.isConnected()) c.sendText(pong.toString());
                return;
            }
            if ("hub_hello".equals(type)) {
                String bootId = msg.optString("hub_boot_id", "");
                if (!bootId.isEmpty() && !bootId.equals(currentHubBootId)) {
                    currentHubBootId = bootId;
                    synchronized (seqReplyCache) { seqReplyCache.clear(); }
                    addLog("Nova sessão Hub (" + bootId + "): cache SeqID limpo.");
                }
                return;
            }
            if ("write_approval_request".equals(type)) {
                pendingWriteApproval = msg;
                String code = msg.optString("operator_code", "------");
                String fname = msg.optString("bin_filename", "");
                addLog("[APPROVAL] Solicitação de escrita: " + fname + " | CODIGO OPERADOR: " + code);
                // NB-01: Dedicated notification ID (1793) so statusPollLoop (1792) NEVER overwrites it
                postApprovalNotification("APROVACAO WRITE: codigo " + code + " (" + fname + ")");
                notifyUi();
                return;
            }
            if ("write_approval_ack".equals(type)) {
                // NB-01: When edge physical approval succeeds with approval_token, dispatch write_map automatically!
                boolean ok = msg.optBoolean("approved", false);
                String tok = msg.optString("approval_token", "");
                String binId = msg.optString("bin_id", "");
                String expSha = msg.optString("expected_sha256", "");
                pendingWriteApproval = null;
                cancelApprovalNotification();
                if (ok && !tok.isEmpty() && !binId.isEmpty()) {
                    addLog("[APPROVAL] Token out-of-band recebido! Iniciando write_map autorizado...");
                    try {
                        JSONObject cmd = new JSONObject();
                        cmd.put("action", "write_map");
                        cmd.put("bin_id", binId);
                        cmd.put("expected_sha256", expSha);
                        cmd.put("approval_token", tok);
                        sendServerCommand(cmd, null);
                    } catch (Exception e) {
                        addLog("Erro ao despachar write_map aprovado: " + e.getMessage());
                    }
                }
                notifyUi();
                return;
            }
            if ("j2534_rpc".equals(type)) {
                String rpcId = msg.optString("rpc_id", "");
                int seqId = msg.optInt("seq_id", -1);
                JSONObject req = msg.optJSONObject("req");
                if (req == null) return;
                String opName = req.optString("op", "");
                boolean cacheable = "write_msgs".equals(opName) || "ccp_read_chunk".equals(opName);

                rpcPool.execute(() -> {
                    JSONObject reply = null;
                    if (cacheable && seqId > 0) {
                        synchronized (seqReplyCache) {
                            reply = seqReplyCache.get(seqId);
                        }
                    }
                    if (reply == null) {
                        reply = driver.handleRpc(req);
                        if (cacheable && seqId > 0 && reply.optInt("status", -1) == TactrixUsbDriver.STATUS_NOERROR) {
                            synchronized (seqReplyCache) { seqReplyCache.put(seqId, reply); }
                        }
                    } else {
                        addLog("Dedup SeqID=" + seqId + ": resposta em cache devolvida (anti-duplicação).");
                    }
                    try {
                        JSONObject env = new JSONObject();
                        env.put("type", "j2534_rpc_reply");
                        env.put("rpc_id", rpcId);
                        env.put("seq_id", seqId);
                        env.put("reply", reply);
                        SimpleWebSocketClient c = wsClient;
                        if (c != null && c.isConnected()) c.sendText(env.toString());
                    } catch (Exception e) {
                        addLog("Falha ao enviar rpc_reply: " + e.getMessage());
                    }
                });
            }
        } catch (Exception e) {
            addLog("Erro parse WS: " + e.getMessage());
        }
    }

    public void pushTelemetryNow() {
        SimpleWebSocketClient c = wsClient;
        if (c == null || !c.isConnected()) return;
        try {
            JSONObject t = new JSONObject();
            t.put("type", "client_telemetry");
            t.put("usb_open", driver.isOpen());
            t.put("simulated", driver.isSimulated());
            t.put("fw_version", driver.getFwVersion());
            t.put("vbatt_mv", driver.getVbattMv());
            t.put("tx_frames", driver.txFrames);
            t.put("rx_frames", driver.rxFrames);
            t.put("bytes_transferred", driver.bytesTransferred);
            t.put("flash_blocks_verified", driver.flashBlocksVerified);
            t.put("crc_errors_blocked", driver.crcErrorsBlocked);
            t.put("keepalives_injected", driver.keepAlivesInjected);
            t.put("uds_session_mode", driver.udsSessionMode);
            t.put("phone_battery_pct", readPhoneBatteryPct());
            t.put("wifi_rssi", readWifiRssi());
            c.sendText(t.toString());
        } catch (Exception ignored) { }
    }

    public JSONObject getPendingWriteApproval() { return pendingWriteApproval; }

    public void requestWriteApproval(String binId, String expectedSha256, CommandCallback cb) {
        cmdPool.execute(() -> {
            try {
                String scheme = useTls ? "https://" : "http://";
                URL url = new URL(scheme + serverHost + ":" + serverPort + "/api/request-write-approval");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(3000);
                conn.setReadTimeout(8000);
                conn.setRequestMethod("POST");
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                if (!authToken.isEmpty()) conn.setRequestProperty("X-ROTP-Token", authToken);
                JSONObject body = new JSONObject();
                body.put("bin_id", binId);
                body.put("expected_sha256", expectedSha256);
                body.put("auto_write_on_edge_approve", true);
                byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bytes);
                    os.flush();
                }
                int code = conn.getResponseCode();
                String respStr = readStream(conn);
                conn.disconnect();
                JSONObject obj = new JSONObject(respStr);
                boolean ok = code >= 200 && code < 300 && obj.optBoolean("ok", false);
                String msg = obj.optString("message", obj.optString("error", respStr));
                addLog("Aprovação OOB -> " + msg);
                if (cb != null) cb.onResult(ok, msg);
                notifyUi();
            } catch (Exception e) {
                String msg = "Falha solicitando aprovação de escrita: " + e.getMessage();
                addLog(msg);
                if (cb != null) cb.onResult(false, msg);
                notifyUi();
            }
        });
    }

    public void sendWriteApprovalDecision(String challengeId, boolean approved) {
        SimpleWebSocketClient c = wsClient;
        if (c == null || !c.isConnected()) return;
        cmdPool.execute(() -> {
            try {
                JSONObject env = new JSONObject();
                env.put("type", "write_approval_decision");
                env.put("challenge_id", challengeId);
                env.put("approved", approved);
                c.sendText(env.toString());
                pendingWriteApproval = null;
                cancelApprovalNotification();
                notifyUi();
            } catch (Exception e) {
                addLog("Erro ao enviar decisão de aprovação: " + e.getMessage());
            }
        });
    }

    private void postApprovalNotification(String text) {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(APPROVAL_NOTIF_ID, buildNotification(text));
        } catch (Exception ignored) {}
    }

    private void cancelApprovalNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(APPROVAL_NOTIF_ID);
        } catch (Exception ignored) {}
    }

    private void statusPollLoop(final int myGen) {
        while (running && tunnelGen.get() == myGen) {
            try {
                String scheme = useTls ? "https://" : "http://";
                URL url = new URL(scheme + serverHost + ":" + serverPort + "/api/status");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(2000);
                conn.setReadTimeout(2500);
                conn.setRequestMethod("GET");
                if (!authToken.isEmpty()) conn.setRequestProperty("X-ROTP-Token", authToken);
                if (conn.getResponseCode() == 200) {
                    String body = readStream(conn);
                    JSONObject st = new JSONObject(body);
                    lastServerStatus = st;
                    String gate = st.optString("gate_status", "RED");
                    String phase = st.optString("job_phase", "");
                    int prog = st.optInt("job_progress", 0);
                    double vb = st.optDouble("vbatt_v", 0.0);
                    String nText = String.format(Locale.US, "Gate %s · VBATT %.2fV · %s (%d%%)", gate, vb, phase, prog);
                    updateNotification(nText);
                    notifyUi();
                }
                conn.disconnect();
            } catch (Exception ignored) { }
            try { Thread.sleep(750); } catch (InterruptedException ignored) { break; }
        }
    }

    public interface CommandCallback {
        void onResult(boolean ok, String message);
    }

    public void sendServerCommand(JSONObject payload, CommandCallback cb) {
        cmdPool.execute(() -> {
            try {
                String scheme = useTls ? "https://" : "http://";
                URL url = new URL(scheme + serverHost + ":" + serverPort + "/api/control/command");
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(3000);
                conn.setReadTimeout(6000);
                conn.setRequestMethod("POST");
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                if (!authToken.isEmpty()) conn.setRequestProperty("X-ROTP-Token", authToken);
                byte[] bytes = payload.toString().getBytes(StandardCharsets.UTF_8);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bytes);
                    os.flush();
                }
                int code = conn.getResponseCode();
                String respStr = readStream(conn);
                conn.disconnect();
                JSONObject obj = new JSONObject(respStr);
                boolean ok = code >= 200 && code < 300 && obj.optBoolean("ok", false);
                String msg = obj.optString("message", obj.optString("error", respStr));
                addLog("Servidor -> " + msg);
                if (cb != null) cb.onResult(ok, msg);
                notifyUi();
            } catch (Exception e) {
                String msg = "Falha comunicando com servidor: " + e.getMessage();
                addLog(msg);
                if (cb != null) cb.onResult(false, msg);
                notifyUi();
            }
        });
    }

    private static String readStream(HttpURLConnection conn) throws Exception {
        BufferedReader br = new BufferedReader(new InputStreamReader(
                conn.getResponseCode() < 400 ? conn.getInputStream() : conn.getErrorStream(),
                StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line);
        br.close();
        return sb.toString();
    }

    private int readPhoneBatteryPct() {
        try {
            BatteryManager bm = (BatteryManager) getSystemService(Context.BATTERY_SERVICE);
            return bm != null ? bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) : -1;
        } catch (Exception e) {
            return -1;
        }
    }

    @SuppressWarnings("deprecation")
    private int readWifiRssi() {
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            WifiInfo wi = wm != null ? wm.getConnectionInfo() : null;
            return wi != null ? wi.getRssi() : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    @SuppressWarnings("deprecation")
    private void acquirePowerAndWifiLocks() {
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "RotpEdge::TunnelCpuLock");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire();
            }
        } catch (Exception ignored) {}
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                int mode = Build.VERSION.SDK_INT >= 29
                        ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                        : WifiManager.WIFI_MODE_FULL_HIGH_PERF;
                wifiLock = wm.createWifiLock(mode, "RotpEdge::LowLatencyWifiLock");
                wifiLock.setReferenceCounted(false);
                wifiLock.acquire();
            }
        } catch (Exception ignored) {}
    }

    private void releasePowerAndWifiLocks() {
        try { if (wakeLock != null && wakeLock.isHeld()) wakeLock.release(); } catch (Exception ignored) {}
        try { if (wifiLock != null && wifiLock.isHeld()) wifiLock.release(); } catch (Exception ignored) {}
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "ROTP Túnel OBD & Status", NotificationManager.IMPORTANCE_LOW);
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, openIntent, Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_IMMUTABLE : 0);
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return b.setContentTitle("ROTP Cockpit · ECU Bridge")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setOngoing(true)
                .setContentIntent(pi)
                .build();
    }

    private void updateNotification(String text) {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
        } catch (Exception ignored) {}
    }
}
