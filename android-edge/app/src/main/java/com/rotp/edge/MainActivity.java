package com.rotp.edge;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * ROTP Cockpit — Native Android Status & Server Agent Controller for Android Edge.
 *
 * Lets the car owner inside the vehicle:
 *   1. Keep Tactrix OpenPort 2.0 connected via USB-OTG + ForegroundService + WifiLock Low-Latency.
 *   2. Monitor live VBATT (Pin 16), Tactrix FW, LAN RTT/loss/reconnects, USB License Dongle & PCMflash status.
 *   3. Directly command the Server Agents on 192.168.1.100:9254:
 *      - Pre-Flight (Agent 1), Identify ECU, Read Backup, Read/Clear DTC, Verify Binary,
 *      - Write Map (Agent 2 — gated by GREEN status + mandatory human confirmation dialog!).
 */
public final class MainActivity extends Activity implements RotpForegroundService.UiObserver {

    private RotpForegroundService service;
    private boolean bound = false;

    private TextView txtGateBadge;
    private TextView txtAlertBanner;
    private EditText edtServer;
    private EditText edtToken;
    private Button btnConnect;
    private Button btnUsbScan;
    private Button btnSimToggle;

    private TextView cardVbattVal, cardVbattSub;
    private TextView cardUsbVal, cardUsbSub;
    private TextView cardNetVal, cardNetSub;
    private TextView cardPcVal, cardPcSub;

    private TextView txtPhaseTitle, txtPhaseMsg, txtEcuInfo, txtEdgeShield;
    private ProgressBar progressBar;

    private Button btnPreflight, btnIdentify, btnRead, btnReadDtc, btnClearDtc;
    private Button btnRoadTest;
    private TextView txtRoadLive;
    private Spinner spnBins;
    private Button btnVerifyBin, btnWriteMap, btnBatteryOpt;
    private TextView txtLog;

    private final List<JSONObject> verifiedBins = new ArrayList<>();
    private final List<String> binLabels = new ArrayList<>();
    private ArrayAdapter<String> binAdapter;
    private String lastBinsSig = "";

    private final ServiceConnection serviceConn = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = ((RotpForegroundService.LocalBinder) binder).getService();
            bound = true;
            service.setUiObserver(MainActivity.this);
            boolean autoRoad = getIntent() != null && getIntent().getBooleanExtra("start_road_test", false);
            if (autoRoad) {
                service.startRoadTest();
            } else if (!service.isRunning() && !service.isRoadTestActive()) {
                service.startTunnel(edtServer.getText().toString(), edtToken.getText().toString());
            }
            service.scanAndConnectUsb();
            refreshUi();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            bound = false;
            service = null;
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        setContentView(buildRootView());

        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 101);
        }

        Intent svcIntent = new Intent(this, RotpForegroundService.class);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(svcIntent);
        else startService(svcIntent);
        bindService(svcIntent, serviceConn, Context.BIND_AUTO_CREATE);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (service != null) {
            service.scanAndConnectUsb();
            if (intent != null && intent.getBooleanExtra("start_road_test", false)) {
                service.startRoadTest();
                refreshUi();
            }
        }
    }

    @Override
    protected void onDestroy() {
        if (bound && service != null) {
            service.setUiObserver(null);
            unbindService(serviceConn);
            bound = false;
        }
        super.onDestroy();
    }

    @Override
    public void onStateUpdated() {
        runOnUiThread(this::refreshUi);
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private GradientDrawable roundedBg(int fillColor, int strokeColor, int radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) gd.setStroke(dp(1), strokeColor);
        return gd;
    }

    private Button makeBtn(String label, int bgColor, int textColor, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(textColor);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        b.setBackground(roundedBg(bgColor, 0x33FFFFFF, 10));
        b.setPadding(dp(10), dp(10), dp(10), dp(10));
        b.setMinimumHeight(dp(42));
        b.setOnClickListener(click);
        return b;
    }

    private View buildRootView() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xFF090D16);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(14), dp(14), dp(14), dp(24));
        scroll.addView(root);

        // Android 15-17 Edge-to-Edge safe area insets (status bar + nav bar)
        scroll.setOnApplyWindowInsetsListener((v, insets) -> {
            int top = dp(14);
            int bot = dp(24);
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets sys = insets.getInsets(android.view.WindowInsets.Type.systemBars());
                top = sys.top + dp(10);
                bot = sys.bottom + dp(20);
            } else {
                top = insets.getSystemWindowInsetTop() + dp(10);
                bot = insets.getSystemWindowInsetBottom() + dp(20);
            }
            root.setPadding(dp(14), top, dp(14), bot);
            return insets;
        });

        // 1. Header + Gate Pill
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        root.addView(header);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams lpFlex = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        header.addView(titleCol, lpFlex);

        TextView title = new TextView(this);
        title.setText("ECU FLASH · ROTP COCKPIT");
        title.setTextColor(0xFFF8FAFC);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        titleCol.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Túnel USB-OTG Resiliente & Controle de Agentes");
        subtitle.setTextColor(0xFF94A3B8);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        titleCol.addView(subtitle);

        txtGateBadge = new TextView(this);
        txtGateBadge.setText("OFFLINE");
        txtGateBadge.setTextColor(Color.WHITE);
        txtGateBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        txtGateBadge.setTypeface(Typeface.DEFAULT_BOLD);
        txtGateBadge.setPadding(dp(12), dp(6), dp(12), dp(6));
        txtGateBadge.setBackground(roundedBg(0xFF334155, 0xFF64748B, 20));
        header.addView(txtGateBadge);

        // 2. Dynamic Alert Banner
        txtAlertBanner = new TextView(this);
        txtAlertBanner.setTextColor(Color.WHITE);
        txtAlertBanner.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        txtAlertBanner.setTypeface(Typeface.DEFAULT_BOLD);
        txtAlertBanner.setPadding(dp(12), dp(10), dp(12), dp(10));
        txtAlertBanner.setVisibility(View.GONE);
        LinearLayout.LayoutParams lpBanner = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lpBanner.topMargin = dp(10);
        root.addView(txtAlertBanner, lpBanner);

        // 3. Server Connection Bar
        LinearLayout connCard = new LinearLayout(this);
        connCard.setOrientation(LinearLayout.VERTICAL);
        connCard.setBackground(roundedBg(0xFF111827, 0xFF1E293B, 12));
        connCard.setPadding(dp(10), dp(10), dp(10), dp(10));
        LinearLayout.LayoutParams lpCard = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lpCard.topMargin = dp(10);
        root.addView(connCard, lpCard);

        LinearLayout rowSrv = new LinearLayout(this);
        rowSrv.setOrientation(LinearLayout.HORIZONTAL);
        rowSrv.setGravity(Gravity.CENTER_VERTICAL);
        connCard.addView(rowSrv);

        edtServer = new EditText(this);
        edtServer.setText("192.168.1.100:9254");
        edtServer.setTextColor(0xFFF8FAFC);
        edtServer.setHintTextColor(0xFF64748B);
        edtServer.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        edtServer.setSingleLine(true);
        edtServer.setBackground(roundedBg(0xFF0B1120, 0xFF334155, 8));
        edtServer.setPadding(dp(10), dp(8), dp(10), dp(8));
        rowSrv.addView(edtServer, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        btnConnect = makeBtn("CONECTAR", 0xFF0284C7, Color.WHITE, v -> {
            if (service == null) return;
            if (service.isRunning()) service.stopTunnel();
            else service.startTunnel(edtServer.getText().toString(), edtToken.getText().toString());
            refreshUi();
        });
        LinearLayout.LayoutParams lpBtn = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lpBtn.leftMargin = dp(8);
        rowSrv.addView(btnConnect, lpBtn);

        edtToken = new EditText(this);
        edtToken.setHint("ROTP_AUTH_TOKEN (opcional)");
        edtToken.setTextColor(0xFFF8FAFC);
        edtToken.setHintTextColor(0xFF64748B);
        edtToken.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        edtToken.setSingleLine(true);
        edtToken.setBackground(roundedBg(0xFF0B1120, 0xFF334155, 8));
        edtToken.setPadding(dp(10), dp(7), dp(10), dp(7));
        LinearLayout.LayoutParams lpTok = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lpTok.topMargin = dp(6);
        connCard.addView(edtToken, lpTok);

        LinearLayout rowHw = new LinearLayout(this);
        rowHw.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lpRow = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lpRow.topMargin = dp(8);
        connCard.addView(rowHw, lpRow);

        btnUsbScan = makeBtn("Buscar Tactrix USB", 0xFF1E293B, 0xFFE2E8F0, v -> {
            if (service != null) service.scanAndConnectUsb();
        });
        btnSimToggle = makeBtn("Simulador ECU: OFF", 0xFF312E81, 0xFFE0E7FF, v -> {
            if (service != null) service.setSimulatorEnabled(!service.getDriver().isSimulated());
        });
        btnBatteryOpt = makeBtn("Sem Sleep", 0xFF1E293B, 0xFF94A3B8, v -> requestIgnoreBatteryOpt());

        LinearLayout.LayoutParams lpW = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        LinearLayout.LayoutParams lpW2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lpW2.leftMargin = dp(6);
        rowHw.addView(btnUsbScan, lpW);
        rowHw.addView(btnSimToggle, lpW2);
        LinearLayout.LayoutParams lpSmall = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lpSmall.leftMargin = dp(6);
        rowHw.addView(btnBatteryOpt, lpSmall);

        // 4. 2x2 Live Telemetry Grid
        LinearLayout gridRow1 = new LinearLayout(this);
        gridRow1.setOrientation(LinearLayout.HORIZONTAL);
        root.addView(gridRow1, lpCard);

        TextView[] c1 = addStatCard(gridRow1, "BATERIA CARRO (VBATT)", false);
        cardVbattVal = c1[0]; cardVbattSub = c1[1];
        TextView[] c2 = addStatCard(gridRow1, "TACTRIX USB-OTG", true);
        cardUsbVal = c2[0]; cardUsbSub = c2[1];

        LinearLayout gridRow2 = new LinearLayout(this);
        gridRow2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lpG2 = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lpG2.topMargin = dp(8);
        root.addView(gridRow2, lpG2);

        TextView[] c3 = addStatCard(gridRow2, "TÚNEL WI-FI LAN", false);
        cardNetVal = c3[0]; cardNetSub = c3[1];
        TextView[] c4 = addStatCard(gridRow2, "SERVIDOR PCMFLASH", true);
        cardPcVal = c4[0]; cardPcSub = c4[1];

        // 5. Progress & Vehicle State Panel
        LinearLayout progCard = new LinearLayout(this);
        progCard.setOrientation(LinearLayout.VERTICAL);
        progCard.setBackground(roundedBg(0xFF111827, 0xFF1E293B, 12));
        progCard.setPadding(dp(12), dp(10), dp(12), dp(12));
        root.addView(progCard, lpCard);

        txtPhaseTitle = new TextView(this);
        txtPhaseTitle.setText("Pronto — Aguardando comando");
        txtPhaseTitle.setTextColor(0xFF38BDF8);
        txtPhaseTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        txtPhaseTitle.setTypeface(Typeface.DEFAULT_BOLD);
        progCard.addView(txtPhaseTitle);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(0);
        LinearLayout.LayoutParams lpPb = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(10));
        lpPb.topMargin = dp(6);
        lpPb.bottomMargin = dp(6);
        progCard.addView(progressBar, lpPb);

        txtPhaseMsg = new TextView(this);
        txtPhaseMsg.setText("Conecte o Tactrix no carro ou ative o Simulador e toque em Verificar Túnel.");
        txtPhaseMsg.setTextColor(0xFFCBD5E1);
        txtPhaseMsg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        progCard.addView(txtPhaseMsg);

        txtEcuInfo = new TextView(this);
        txtEcuInfo.setText("ECU: aguardando identificação (0x1A)");
        txtEcuInfo.setTextColor(0xFF94A3B8);
        txtEcuInfo.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        txtEcuInfo.setTypeface(Typeface.MONOSPACE);
        txtEcuInfo.setPadding(0, dp(6), 0, 0);
        progCard.addView(txtEcuInfo);

        txtEdgeShield = new TextView(this);
        txtEdgeShield.setText("Escudo Borda: KeepAlive=0 · CRC32 OK=0 · Bloqueados=0 · Reconexões=0");
        txtEdgeShield.setTextColor(0xFF64748B);
        txtEdgeShield.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        txtEdgeShield.setPadding(0, dp(4), 0, 0);
        progCard.addView(txtEdgeShield);

        // 5b. Autonomous Offline Road-Test Logger & Safety Watchdog Card
        LinearLayout roadCard = new LinearLayout(this);
        roadCard.setOrientation(LinearLayout.VERTICAL);
        roadCard.setBackground(roundedBg(0xFF0B1F1A, 0xFF10B981, 12));
        roadCard.setPadding(dp(12), dp(10), dp(12), dp(12));
        root.addView(roadCard, lpCard);

        btnRoadTest = makeBtn("TESTE DE RUA OFFLINE (LOG CSV + ALERTAS): OFF", 0xFF059669, Color.WHITE, v -> {
            if (service == null) return;
            if (service.isRoadTestActive()) {
                service.stopRoadTest();
                toast("Teste de Rua encerrado! CSV salvo no celular.");
            } else {
                service.startRoadTest();
                toast("Modo Teste de Rua ATIVO! Gravando CSV + Alertas offline.");
            }
            refreshUi();
        });
        roadCard.addView(btnRoadTest, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(48)));

        txtRoadLive = new TextView(this);
        txtRoadLive.setText("Pronto p/ gravar logs OBD2 em 2º plano sem Wi-Fi (Tactrix USB-OTG).");
        txtRoadLive.setTextColor(0xFFA7F3D0);
        txtRoadLive.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        txtRoadLive.setTypeface(Typeface.MONOSPACE);
        txtRoadLive.setPadding(0, dp(6), 0, 0);
        roadCard.addView(txtRoadLive);

        // 6. Agent Control Panel
        LinearLayout ctrlCard = new LinearLayout(this);
        ctrlCard.setOrientation(LinearLayout.VERTICAL);
        ctrlCard.setBackground(roundedBg(0xFF111827, 0xFF1E293B, 12));
        ctrlCard.setPadding(dp(12), dp(10), dp(12), dp(12));
        root.addView(ctrlCard, lpCard);

        TextView ctrlTitle = new TextView(this);
        ctrlTitle.setText("CONTROLE DOS AGENTES NO SERVIDOR");
        ctrlTitle.setTextColor(0xFF94A3B8);
        ctrlTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        ctrlTitle.setTypeface(Typeface.DEFAULT_BOLD);
        ctrlCard.addView(ctrlTitle);

        LinearLayout cmdRow1 = new LinearLayout(this);
        cmdRow1.setOrientation(LinearLayout.HORIZONTAL);
        ctrlCard.addView(cmdRow1, lpRow);

        btnPreflight = makeBtn("1. Verificar Túnel", 0xFF0369A1, Color.WHITE, v -> sendSimpleCmd("preflight"));
        btnIdentify = makeBtn("2. Identificar ECU", 0xFF0F766E, Color.WHITE, v -> sendSimpleCmd("identify"));
        cmdRow1.addView(btnPreflight, lpW);
        cmdRow1.addView(btnIdentify, lpW2);

        LinearLayout cmdRow2 = new LinearLayout(this);
        cmdRow2.setOrientation(LinearLayout.HORIZONTAL);
        ctrlCard.addView(cmdRow2, lpRow);

        btnRead = makeBtn("3. Ler Backup", 0xFF1E3A8A, Color.WHITE, v -> sendSimpleCmd("read_backup"));
        btnReadDtc = makeBtn("Ler DTC", 0xFF334155, Color.WHITE, v -> sendSimpleCmd("read_dtc"));
        btnClearDtc = makeBtn("Limpar DTC", 0xFF475569, Color.WHITE, v -> sendSimpleCmd("clear_dtc"));
        cmdRow2.addView(btnRead, lpW);
        cmdRow2.addView(btnReadDtc, lpW2);
        cmdRow2.addView(btnClearDtc, lpW2);

        // Map selector row
        LinearLayout binRow = new LinearLayout(this);
        binRow.setOrientation(LinearLayout.HORIZONTAL);
        binRow.setGravity(Gravity.CENTER_VERTICAL);
        ctrlCard.addView(binRow, lpRow);

        spnBins = new Spinner(this);
        spnBins.setBackground(roundedBg(0xFF0B1120, 0xFF334155, 8));
        binAdapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, binLabels);
        spnBins.setAdapter(binAdapter);
        binRow.addView(spnBins, new LinearLayout.LayoutParams(0, dp(42), 1f));

        btnVerifyBin = makeBtn("Auditar 2MB", 0xFF334155, 0xFFE2E8F0, v -> {
            JSONObject bin = getSelectedBin();
            if (bin == null) { toast("Nenhum binário carregado do servidor."); return; }
            try {
                JSONObject p = new JSONObject();
                p.put("action", "verify_bin");
                p.put("bin_id", bin.optString("id"));
                sendCmdPayload(p);
            } catch (Exception ignored) {}
        });
        binRow.addView(btnVerifyBin, lpBtn);

        // Big Write Button
        btnWriteMap = makeBtn("4. ESCREVER MAPA NA ECU (WRITE)", 0xFFB91C1C, Color.WHITE, v -> confirmAndWriteMap());
        LinearLayout.LayoutParams lpWrite = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(50));
        lpWrite.topMargin = dp(10);
        ctrlCard.addView(btnWriteMap, lpWrite);

        // 7. Live Event Console
        TextView logHdr = new TextView(this);
        logHdr.setText("LOG EM TEMPO REAL (SERVIDOR & BORDA)");
        logHdr.setTextColor(0xFF64748B);
        logHdr.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        logHdr.setTypeface(Typeface.DEFAULT_BOLD);
        logHdr.setPadding(dp(2), dp(12), 0, dp(4));
        root.addView(logHdr);

        txtLog = new TextView(this);
        txtLog.setBackground(roundedBg(0xFF050811, 0xFF1E293B, 10));
        txtLog.setTextColor(0xFF94A3B8);
        txtLog.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        txtLog.setTypeface(Typeface.MONOSPACE);
        txtLog.setPadding(dp(10), dp(10), dp(10), dp(10));
        txtLog.setMinLines(8);
        root.addView(txtLog);

        return scroll;
    }

    private TextView[] addStatCard(LinearLayout parent, String label, boolean rightMargin) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundedBg(0xFF111827, 0xFF1E293B, 12));
        card.setPadding(dp(10), dp(10), dp(10), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        if (rightMargin) lp.leftMargin = dp(8);
        parent.addView(card, lp);

        TextView lbl = new TextView(this);
        lbl.setText(label);
        lbl.setTextColor(0xFF64748B);
        lbl.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        lbl.setTypeface(Typeface.DEFAULT_BOLD);
        card.addView(lbl);

        TextView val = new TextView(this);
        val.setText("—");
        val.setTextColor(0xFFF8FAFC);
        val.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        val.setTypeface(Typeface.DEFAULT_BOLD);
        val.setPadding(0, dp(4), 0, dp(2));
        val.setSingleLine(true);
        val.setEllipsize(TextUtils.TruncateAt.END);
        card.addView(val);

        TextView sub = new TextView(this);
        sub.setText("aguardando...");
        sub.setTextColor(0xFF94A3B8);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        card.addView(sub);

        return new TextView[]{val, sub};
    }

    private JSONObject getSelectedBin() {
        int idx = spnBins.getSelectedItemPosition();
        if (idx >= 0 && idx < verifiedBins.size()) return verifiedBins.get(idx);
        return verifiedBins.isEmpty() ? null : verifiedBins.get(0);
    }

    private void sendSimpleCmd(String action) {
        try {
            JSONObject p = new JSONObject();
            p.put("action", action);
            sendCmdPayload(p);
        } catch (Exception ignored) {}
    }

    private void sendCmdPayload(JSONObject payload) {
        if (service == null || !service.isWsConnected()) {
            toast("Conecte o túnel ao servidor primeiro!");
            return;
        }
        service.sendServerCommand(payload, (ok, msg) -> runOnUiThread(() -> {
            if (!ok) toast(msg);
        }));
    }

    private void confirmAndWriteMap() {
        if (service == null) return;
        JSONObject st = service.getLastServerStatus();
        JSONObject bin = getSelectedBin();
        if (st == null || bin == null) {
            toast("Aguarde sincronização com o servidor.");
            return;
        }
        String gate = st.optString("gate_status", "RED");
        boolean isSim = service.getDriver().isSimulated();
        if (!"GREEN".equals(gate) && !("SIM_GREEN".equals(gate) && isSim)) {
            toast("BLOQUEADO: Gate está em " + gate + ". Execute 'Verificar Túnel' e garanta VBATT >= 12.5V.");
            return;
        }
        double vb = st.optDouble("vbatt_v", 0.0);
        JSONObject pf = st.optJSONObject("preflight");
        String rttStr = pf != null ? String.valueOf(pf.opt("rtt_p95_ms")) : "?";

        String summary = (isSim ? "[MODO SIMULADOR SEGURO — ECU VIRTUAL]\n\n" : "[WARN] GRAVAÇÃO REAL NA ECU ME(G)17.9.2 [WARN]\n\n")
                + "• Mapa: " + bin.optString("label") + "\n"
                + "• Arquivo: " + bin.optString("filename") + "\n"
                + "• Tamanho: " + bin.optInt("size_bytes") + " bytes (2.0 MB)\n"
                + "• Checksums: " + bin.optInt("checksums_valid") + "/62 válidos\n"
                + "• SHA-256: " + bin.optString("sha256_short") + "...\n"
                + "• Módulo PCMflash: [19] ME17.9.2 + Verify&Fix CRC\n"
                + "• Tensão Bateria: " + String.format(Locale.US, "%.2f V", vb) + "\n"
                + "• Túnel LAN RTT p95: " + rttStr + " ms (0% perda)\n\n"
                + "Confirme antes de prosseguir:\n"
                + "1. Ignição ON (motor DESLIGADO)\n"
                + "2. Carregador/fonte conectado na bateria\n"
                + "3. Faróis, A/C e multimídia desligados\n"
                + "4. NÃO desligar a chave nem desconectar o cabo durante o processo!";

        new AlertDialog.Builder(this)
                .setTitle(isSim ? "Confirmar Simulação de Escrita" : "SOLICITAR APROVAÇÃO DE ESCRITA NA ECU")
                .setMessage(summary)
                .setNegativeButton("Cancelar", null)
                .setPositiveButton(isSim ? "RODAR SIMULAÇÃO" : "SOLICITAR DESAFIO DE ESCRITA", (d, w) -> {
                    try {
                        if (isSim) {
                            JSONObject p = new JSONObject();
                            p.put("action", "write_map");
                            p.put("bin_id", bin.optString("id"));
                            p.put("expected_sha256", bin.optString("sha256"));
                            sendCmdPayload(p);
                        } else {
                            // NB-01: 2-step out-of-band physical write approval (F-03)
                            service.requestWriteApproval(bin.optString("id"), bin.optString("sha256"), (ok, msg) ->
                                    runOnUiThread(() -> {
                                        if (!ok) toast(msg);
                                        else checkPendingWriteApprovalDialog();
                                    }));
                        }
                    } catch (Exception ignored) {}
                })
                .show();
    }

    private String lastShownChallengeId = "";

    private void checkPendingWriteApprovalDialog() {
        if (service == null || isFinishing()) return;
        JSONObject req = service.getPendingWriteApproval();
        if (req == null) return;
        String cid = req.optString("challenge_id", "");
        if (cid.isEmpty() || cid.equals(lastShownChallengeId)) return;
        lastShownChallengeId = cid;
        String code = req.optString("operator_code", "------");
        String fname = req.optString("bin_filename", "");
        String shaShort = req.optString("sha256_short", "");
        String ecuSw = req.optString("ecu_sw", "?");
        String ecuCal = req.optString("ecu_cal", "?");
        String msg = "[APROVAÇÃO FÍSICA OUT-OF-BAND]\n\n"
                + "Código Operador: " + code + "\n"
                + "Arquivo: " + fname + "\n"
                + "SHA-256: " + shaShort + "...\n"
                + "ECU Ao Vivo: " + ecuSw + " / " + ecuCal + "\n\n"
                + "Deseja autorizar a gravação REAL nesta ECU agora?";
        new AlertDialog.Builder(this)
                .setTitle("APROVAR GRAVAÇÃO NA ECU (" + code + ")")
                .setMessage(msg)
                .setCancelable(false)
                .setNegativeButton("NEGAR", (d, w) -> service.sendWriteApprovalDecision(cid, false))
                .setPositiveButton("APROVAR E GRAVAR", (d, w) -> service.sendWriteApprovalDecision(cid, true))
                .show();
    }

    private void requestIgnoreBatteryOpt() {
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null && pm.isIgnoringBatteryOptimizations(getPackageName())) {
                toast("Otimização de bateria já está desativada para o ROTP Cockpit!");
                return;
            }
            Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
            i.setData(Uri.parse("package:" + getPackageName()));
            startActivity(i);
        } catch (Exception e) {
            toast("Abra Config > Apps > ROTP Cockpit > Bateria > Sem restrições.");
        }
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
    }

    private void refreshUi() {
        if (service == null) return;
        TactrixUsbDriver drv = service.getDriver();
        JSONObject st = service.getLastServerStatus();

        btnConnect.setText(service.isRunning() ? "PARAR" : "CONECTAR");
        btnConnect.setBackground(roundedBg(service.isRunning() ? 0xFFDC2626 : 0xFF0284C7, 0x33FFFFFF, 10));
        btnSimToggle.setText(drv.isSimulated() ? "Simulador: ON" : "Simulador: OFF");
        btnSimToggle.setBackground(roundedBg(drv.isSimulated() ? 0xFF6D28D9 : 0xFF1E293B, 0x33FFFFFF, 10));

        // Autonomous Offline Road-Test Logger UI
        RoadTestLogger rl = service.getRoadLogger();
        boolean roadOn = service.isRoadTestActive();
        btnRoadTest.setText(roadOn
                ? "[CRITICAL] PARAR TESTE DE RUA (GRAVANDO CSV + ALERTAS)"
                : "INICIAR TESTE DE RUA OFFLINE (LOG + ALERTAS)");
        btnRoadTest.setBackground(roundedBg(roadOn ? 0xFFDC2626 : 0xFF059669, 0x33FFFFFF, 10));
        if (rl != null && (roadOn || rl.sampleCount > 0)) {
            txtRoadLive.setText(rl.liveSummary + "\nCSV: " + rl.currentCsvName);
            if ("crit".equals(rl.lastAlertLevel) && !rl.lastAlertText.isEmpty()) {
                txtAlertBanner.setVisibility(View.VISIBLE);
                txtAlertBanner.setText(rl.lastAlertText);
                txtAlertBanner.setBackground(roundedBg(0xFFB91C1C, 0x55FFFFFF, 10));
            }
        }

        // Telemetry Cards
        double vb = drv.getVbattMv() / 1000.0;
        if (vb <= 0 && st != null) vb = st.optDouble("vbatt_v", 0.0);
        cardVbattVal.setText(vb > 0 ? String.format(Locale.US, "%.2f V", vb) : "— V");
        if (vb >= 12.50) {
            cardVbattVal.setTextColor(0xFF4ADE80);
            cardVbattSub.setText("Seguro p/ Escrita (>= 12.5V)");
        } else if (vb >= 12.10) {
            cardVbattVal.setTextColor(0xFFFACC15);
            cardVbattSub.setText("Somente Leitura (ligue fonte)");
        } else if (vb > 0) {
            cardVbattVal.setTextColor(0xFFF87171);
            cardVbattSub.setText("CRÍTICA (< 12.1V) — BLOQUEADO");
        } else {
            cardVbattVal.setTextColor(0xFF94A3B8);
            cardVbattSub.setText("Aguardando pino 16 OBD");
        }

        if (drv.isOpen()) {
            cardUsbVal.setText(drv.isSimulated() ? "SIMULADOR" : "CONECTADO");
            cardUsbVal.setTextColor(drv.isSimulated() ? 0xFFC084FC : 0xFF4ADE80);
            cardUsbSub.setText("FW: " + drv.getFwVersion());
        } else {
            cardUsbVal.setText("DESCONECTADO");
            cardUsbVal.setTextColor(0xFFF87171);
            cardUsbSub.setText("Plugue Tactrix via USB-OTG");
        }

        if (service.isWsConnected()) {
            JSONObject pf = st != null ? st.optJSONObject("preflight") : null;
            double rtt = (pf != null && !pf.isNull("rtt_avg_ms")) ? pf.optDouble("rtt_avg_ms") : service.getLastRttMs();
            double loss = (pf != null && !pf.isNull("loss_pct")) ? pf.optDouble("loss_pct") : -1;
            cardNetVal.setText(rtt >= 0 ? String.format(Locale.US, "%.1f ms", rtt) : "ONLINE");
            cardNetVal.setTextColor((loss > 0 || rtt > 25) ? 0xFFFACC15 : 0xFF4ADE80);
            cardNetSub.setText(loss >= 0
                    ? String.format(Locale.US, "Perda %.0f%% · Reconexões %d", loss, service.getLocalReconnects())
                    : "Conectado · Execute Pre-Flight");
        } else {
            cardNetVal.setText("OFFLINE");
            cardNetVal.setTextColor(0xFFF87171);
            cardNetSub.setText("Buscando " + service.getServerEndpoint());
        }

        // Server / PCMflash card + Gate + Progress
        String gate = "OFFLINE";
        boolean busy = false;
        boolean flashActive = false;
        if (st != null) {
            gate = st.optString("gate_status", "RED");
            boolean dongle = st.optBoolean("dongle_present", false);
            boolean j2534 = st.optBoolean("rotp_j2534_registered", false);
            cardPcVal.setText(dongle ? "DONGLE OK" : "SEM DONGLE");
            cardPcVal.setTextColor(dongle ? 0xFF4ADE80 : 0xFFF87171);
            cardPcSub.setText((j2534 ? "J2534 ROTP OK" : "Registrar DLL") + " · Mod [19]");

            busy = !st.isNull("active_job") && !st.optString("active_job", "").isEmpty();
            flashActive = st.optBoolean("flash_active", false);
            txtPhaseTitle.setText(st.optString("job_phase", "Pronto"));
            progressBar.setProgress(st.optInt("job_progress", 0));
            txtPhaseMsg.setText(st.optString("job_message", ""));

            JSONObject ecu = st.optJSONObject("ecu_info");
            if (ecu != null && ecu.length() > 0) {
                String rawId = ecu.optString("raw_id", "");
                if (!rawId.isEmpty()) {
                    txtEcuInfo.setText("ECU: " + rawId);
                } else {
                    txtEcuInfo.setText(String.format("ECU: %s | SW: %s | Cal: %s",
                            ecu.optString("ecu", "?"),
                            ecu.optString("sw_version", "?"),
                            ecu.optString("calibration", "?")));
                }
            }

            // Alert banner
            String alertTxt = st.optString("alert_text", "");
            String alertLvl = st.optString("alert_level", "info");
            if (!alertTxt.isEmpty()) {
                txtAlertBanner.setVisibility(View.VISIBLE);
                txtAlertBanner.setText(alertTxt);
                int bg = "danger".equals(alertLvl) ? 0xFFB91C1C
                        : ("success".equals(alertLvl) ? 0xFF15803D
                        : ("warn".equals(alertLvl) ? 0xFFB45309 : 0xFF1E3A8A));
                txtAlertBanner.setBackground(roundedBg(bg, 0x55FFFFFF, 10));
            } else {
                txtAlertBanner.setVisibility(View.GONE);
            }

            // Sync verified binaries list
            JSONArray bins = st.optJSONArray("verified_bins");
            if (bins != null && bins.length() > 0) {
                String sig = bins.toString();
                if (!sig.equals(lastBinsSig)) {
                    lastBinsSig = sig;
                    verifiedBins.clear();
                    binLabels.clear();
                    for (int i = 0; i < bins.length(); i++) {
                        JSONObject b = bins.optJSONObject(i);
                        if (b != null) {
                            verifiedBins.add(b);
                            binLabels.add(b.optString("label") + " [" + b.optString("sha256_short") + "]");
                        }
                    }
                    binAdapter.notifyDataSetChanged();
                }
            }

            // Combine server logs + local edge logs
            StringBuilder logSb = new StringBuilder();
            JSONArray srvLogs = st.optJSONArray("recent_logs");
            if (srvLogs != null) {
                int start = Math.max(0, srvLogs.length() - 12);
                for (int i = start; i < srvLogs.length(); i++) {
                    logSb.append(srvLogs.optString(i)).append('\n');
                }
            }
            logSb.append("--- BORDA ANDROID ---\n").append(service.getLogsText());
            txtLog.setText(logSb.toString());
        } else {
            cardPcVal.setText("OFFLINE");
            cardPcVal.setTextColor(0xFF94A3B8);
            cardPcSub.setText("Servidor " + service.getServerEndpoint());
            txtLog.setText(service.getLogsText());
        }

        // Gate badge color
        txtGateBadge.setText(gate);
        int gBg = "GREEN".equals(gate) ? 0xFF15803D
                : ("SIM_GREEN".equals(gate) ? 0xFF6D28D9
                : ("YELLOW".equals(gate) ? 0xFFB45309
                : ("RED".equals(gate) ? 0xFFB91C1C : 0xFF334155)));
        txtGateBadge.setBackground(roundedBg(gBg, 0x44FFFFFF, 20));

        txtEdgeShield.setText(String.format(Locale.US,
                "Escudo Borda: KeepAlive=%d · CRC32 OK=%d · Bloq=%d · GraceRec=%d",
                drv.keepAlivesInjected, drv.flashBlocksVerified, drv.crcErrorsBlocked,
                st != null ? st.optInt("grace_recoveries", 0) : 0));

        // Button lock states (never allow accidental clicks during active flash!)
        boolean canCmd = service.isWsConnected() && !busy && !flashActive;
        btnPreflight.setEnabled(canCmd);
        btnIdentify.setEnabled(canCmd && drv.isOpen());
        btnRead.setEnabled(canCmd && drv.isOpen());
        btnReadDtc.setEnabled(canCmd && drv.isOpen());
        btnClearDtc.setEnabled(canCmd && drv.isOpen());
        btnConnect.setEnabled(!flashActive);
        btnSimToggle.setEnabled(!flashActive);
        btnUsbScan.setEnabled(!flashActive);
        checkPendingWriteApprovalDialog();

        boolean canWrite = canCmd && drv.isOpen()
                && ("GREEN".equals(gate) || ("SIM_GREEN".equals(gate) && drv.isSimulated()));
        btnWriteMap.setEnabled(canWrite);
        btnWriteMap.setAlpha(canWrite ? 1.0f : 0.40f);
        btnWriteMap.setText(drv.isSimulated()
                ? "4. TESTAR ESCRITA (MODO SIMULADOR)"
                : "4. ESCREVER MAPA NA ECU (WRITE)");
    }
}
