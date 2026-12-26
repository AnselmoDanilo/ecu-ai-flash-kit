package com.rotp.edge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.media.RingtoneManager;
import android.media.ToneGenerator;
import android.os.Build;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Autonomous Offline OBD2 + Passive C-CAN 50 Hz Road-Test Logger & 7-Pillar Safety Watchdog.
 * Runs 100% locally on Android Edge over Tactrix OpenPort 2.0 USB-OTG (CAN 500 kbps),
 * requires ZERO Wi-Fi, logs ~2-3 Hz OBD2 (ECU 0x7E0/0x7E8 + TCU 0x7E1/0x7E9) fused with
 * passive 50 Hz C-CAN broadcast frames (0x18F, 0x260, 0x43F, 0x440, 0x545 from azera_hg.dbc),
 * and fires loud audible + vibration + heads-up Android alerts even with screen OFF.
 */
public final class RoadTestLogger {

    public static final String ALERT_CHANNEL_ID = "rotp_safety_alerts_v1";
    private static final int CRIT_NOTIF_ID = 1799;
    private static final int WARN_NOTIF_ID = 1798;

    private static final String[] CRITICAL_DTC_PREFIXES = {
            "P030", "P060", "P017", "P032", "P033", "P001", "P002",
            "P210", "P211", "P212", "P213", "P020", "P07"
    };

    // Validated Hyundai Azera HG (G6DE + A6LF1) passive C-CAN broadcast IDs (azera_hg.dbc)
    private static final int CAN_ID_EMS_H12 = 0x18F;
    private static final int CAN_ID_EMS16   = 0x260;
    private static final int CAN_ID_TCU11   = 0x43F;
    private static final int CAN_ID_TCU12   = 0x440;
    private static final int CAN_ID_EMS14   = 0x545;

    /** Live decoded snapshot of passive 50 Hz C-CAN frames fused into each CSV sample. */
    private static final class CanPassiveState {
        Integer tcuGear = null;       // 0x440 CUR_GR (0..15)
        Double atfC = null;           // 0x43F TEMP_AT (deg C)
        Double nTcRpm = null;         // 0x43F N_TC (rpm)
        Double spkRtdTcuPeak = null;  // 0x440 SPK_RTD_TCU peak abs in window (deg)
        Double tqiPct = null;         // 0x260 TQI (%)
        Double tqiTcuPct = null;      // 0x43F TQI_TCU (%)
        Double etlTcuNm = null;       // 0x440 ETL_TCU (Nm)
        Double spkTimeCur = null;     // 0x260 SPK_TIME_CUR (deg, 0.375 resolution)
        Double altDutyPct = null;     // 0x545 BAT_Alt_FR_Duty (%)
        Double tempFuelC = null;      // 0x545 TEMP_FUEL (deg C)
        int fTcuLatched = 0;          // 0x43F F_TCU (0..3)
        int etcLimpLatched = 0;       // 0x18F CF_Ems_EtcLimpMod (0/1)
        int lMilLatched = 0;          // 0x545 L_MIL (0/1)
        long passiveFrameCount = 0;
        boolean hasCanAtf = false;

        void resetWindowLatches() {
            spkRtdTcuPeak = null;
            fTcuLatched = 0;
            etcLimpLatched = 0;
            lMilLatched = 0;
        }
    }

    public interface Callback {
        void onLog(String msg);
        void onStatusNotification(String summaryLine);
        void onUiUpdate();
    }

    private final Context ctx;
    private final TactrixUsbDriver driver;
    private final Callback cb;
    private final CanPassiveState canState = new CanPassiveState();

    private volatile boolean active = false;
    private Thread workerThread;

    // Configurable calibration tag for output CSV filename & notifications
    public volatile String calTag = "ecu_post_flash";
    public volatile String calDisplayName = "Post-Flash Watchdog";

    // Live snapshot for MainActivity UI
    public volatile int sampleCount = 0;
    public volatile String currentCsvName = "—";
    public volatile String liveSummary = "Inativo";
    public volatile String lastAlertLevel = "ok"; // ok | warn | crit
    public volatile String lastAlertText = "";
    public volatile double lastRpm = 0;
    public volatile int lastSpeed = 0;
    public volatile int lastEct = -99;
    public volatile int lastAtf = -99;
    public volatile double lastVbatt = 0;
    public volatile double lastStft1 = 0, lastStft2 = 0, lastLtft1 = 0, lastLtft2 = 0;
    public volatile double lastTiming = 0;
    public volatile int lastDtcCount = 0;
    public volatile String lastCvn = "";

    public RoadTestLogger(Context ctx, TactrixUsbDriver driver, Callback cb) {
        this.ctx = ctx.getApplicationContext();
        this.driver = driver;
        this.cb = cb;
        createAlertChannel();
    }

    public void setCalibrationLabel(String tag, String displayName) {
        if (tag != null && !tag.trim().isEmpty()) this.calTag = tag.trim();
        if (displayName != null && !displayName.trim().isEmpty()) this.calDisplayName = displayName.trim();
    }

    public boolean isActive() {
        return active;
    }

    public synchronized void start() {
        if (active) return;
        active = true;
        sampleCount = 0;
        lastAlertLevel = "ok";
        lastAlertText = "";
        lastCvn = "";
        canState.passiveFrameCount = 0;
        canState.hasCanAtf = false;
        canState.resetWindowLatches();
        workerThread = new Thread(this::runLoop, "ROTP-RoadTestLogger");
        workerThread.setPriority(Thread.NORM_PRIORITY + 1);
        workerThread.start();
    }

    public synchronized void stop() {
        active = false;
        Thread t = workerThread;
        if (t != null) {
            t.interrupt();
            workerThread = null;
        }
        liveSummary = "Pausado (" + sampleCount + " amostras salvas em " + currentCsvName + ")";
        cb.onUiUpdate();
    }

    private void runLoop() {
        File dir = ctx.getExternalFilesDir("road_logs");
        if (dir == null) dir = new File(ctx.getFilesDir(), "road_logs");
        if (!dir.exists()) dir.mkdirs();

        String stamp = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date());
        File csvFile = new File(dir, calTag + "_" + stamp + ".csv");
        currentCsvName = csvFile.getName();

        cb.onLog("Modo Teste de Rua 7-Pilares INICIADO (USB-OTG + C-CAN 50Hz) -> " + currentCsvName);
        boolean channelOpen = false;
        BufferedWriter bw = null;

        try {
            long waitEnd = System.currentTimeMillis() + 8000;
            while (active && !driver.isOpen() && System.currentTimeMillis() < waitEnd) {
                Thread.sleep(250);
            }
            if (!driver.isOpen()) {
                cb.onLog("[WARN] Tactrix USB-OTG não aberto — aguardando conexão USB...");
            }

            bw = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(csvFile), StandardCharsets.UTF_8));
            bw.write("timestamp,elapsed_s,rpm,speed_kmh,ect_c,iat_c,load_pct,abs_load,map_kpa,tps_pct,pedal_pct,"
                    + "stft_b1,ltft_b1,stft_b2,ltft_b2,lambda_cmd,timing_deg,o2_b1_v,o2_b2_v,cat_temp_c,vbatt_v,"
                    + "tcu_gear,atf_c,n_tc_rpm,slip_rpm,spk_rtd_tcu,tqi_pct,tqi_tcu_pct,etl_tcu_nm,f_tcu,"
                    + "etc_limp,l_mil,alt_duty_pct,temp_fuel_c,cvn,dtcs_active,dtcs_pending,dtcs_permanent,tcu_dtcs,status\n");
            bw.flush();

            long tStart = System.currentTimeMillis();
            long lastSlowDtcMs = 0;
            long lastNotifMs = 0;
            List<String> dtcsActive = new ArrayList<>();
            List<String> dtcsPending = new ArrayList<>();
            List<String> dtcsPermanent = new ArrayList<>();
            List<String> tcuDtcs = new ArrayList<>();
            Map<String, Long> cooldowns = new HashMap<>();

            Integer ect = null, iat = null;
            Double catTempC = null, vbatt = null, fallbackAtfC = null;
            String cvn = "";

            long engineStartedMs = 0;
            long lowVoltSince = 0;
            long trimBadSince = 0;
            long bankImbSince = 0;
            long knockBadSince = 0;
            long wotLeanSince = 0;
            long highIdleSince = 0;
            int commErrors = 0;
            boolean pedalSupported = true;
            boolean catSupported = true;
            boolean startNotified = false;
            int cycle = 0;

            while (active) {
                if (!driver.isOpen()) {
                    channelOpen = false;
                    liveSummary = "Aguardando Tactrix USB-OTG...";
                    cb.onStatusNotification(liveSummary);
                    cb.onUiUpdate();
                    Thread.sleep(600);
                    continue;
                }

                if (!channelOpen) {
                    if (openCan500k()) {
                        channelOpen = true;
                        cvn = readCvn();
                        lastCvn = cvn;
                        dtcsActive = readDtcs(0x7E0, 0x7E8, 0x03);
                        dtcsPending = readDtcs(0x7E0, 0x7E8, 0x07);
                        dtcsPermanent = readDtcs(0x7E0, 0x7E8, 0x0A);
                        tcuDtcs = readTcuDtcs();
                        cb.onLog("[OK] CAN 500k + C-CAN 50Hz aberto! CVN=" + (cvn.isEmpty() ? "?" : cvn)
                                + " | DTC ECU=" + (dtcsActive.size() + dtcsPending.size())
                                + " | DTC TCU=" + tcuDtcs.size());
                        if (!startNotified) {
                            startNotified = true;
                            postSafetyAlert(
                                    "Log Teste de Rua 7-Pilares ATIVO (Offline)",
                                    "Gravando " + calDisplayName + " (CVN " + (cvn.isEmpty() ? "?" : cvn)
                                            + ") em " + currentCsvName + " com C-CAN 50Hz + alertas offline!",
                                    false,
                                    WARN_NOTIF_ID
                            );
                        }
                    } else {
                        cb.onLog("[WARN] Tentando abrir CAN 500k no Tactrix...");
                        Thread.sleep(1000);
                        continue;
                    }
                }

                long now = System.currentTimeMillis();
                byte[] rpmB = readPid(0x0C);
                if (rpmB == null || rpmB.length < 2) {
                    commErrors++;
                    if (commErrors == 10) {
                        liveSummary = "Sem resposta OBD2 (ignição desligada?)";
                        cb.onStatusNotification(liveSummary);
                        cb.onUiUpdate();
                        channelOpen = false;
                    }
                    Thread.sleep(400);
                    continue;
                }
                commErrors = 0;

                double rpm = (((rpmB[0] & 0xFF) << 8) | (rpmB[1] & 0xFF)) / 4.0;
                byte[] spdB = readPid(0x0D);
                byte[] mapB = readPid(0x0B);
                byte[] loadB = readPid(0x04);
                byte[] absLoadB = readPid(0x43);
                byte[] tpsB = readPid(0x11);
                byte[] pedB = pedalSupported ? readPid(0x49) : null;
                if (sampleCount == 0 && pedB == null) pedalSupported = false;
                byte[] lamB = readPid(0x44);
                byte[] ignB = readPid(0x0E);
                byte[] o2_1B = readPid(0x14);
                byte[] o2_2B = readPid(0x18);
                byte[] stft1B = readPid(0x06);
                byte[] ltft1B = readPid(0x07);
                byte[] stft2B = readPid(0x08);
                byte[] ltft2B = readPid(0x09);

                // Slower thermal/electrical PIDs every 3rd cycle (~1.0-1.5s) to keep WOT polling crisp
                if (cycle % 3 == 0 || ect == null) {
                    byte[] ectB = readPid(0x05);
                    byte[] iatB = readPid(0x0F);
                    byte[] catB = catSupported ? readPid(0x3C) : null;
                    if (sampleCount == 0 && catB == null) catSupported = false;
                    byte[] vbB = readPid(0x42);

                    if (ectB != null && ectB.length >= 1) ect = (ectB[0] & 0xFF) - 40;
                    if (iatB != null && iatB.length >= 1) iat = (iatB[0] & 0xFF) - 40;
                    if (catB != null && catB.length >= 2) {
                        catTempC = ((((catB[0] & 0xFF) << 8) | (catB[1] & 0xFF)) / 10.0) - 40.0;
                    }
                    if (vbB != null && vbB.length >= 2) {
                        vbatt = (((vbB[0] & 0xFF) << 8) | (vbB[1] & 0xFF)) / 1000.0;
                    } else if (driver.getVbattMv() > 0) {
                        vbatt = driver.getVbattMv() / 1000.0;
                    }
                }

                // Drain any queued passive C-CAN 50 Hz frames before snapshotting this row
                drainPassiveCan();

                int speed = (spdB != null && spdB.length >= 1) ? (spdB[0] & 0xFF) : 0;
                Integer mapKpa = (mapB != null && mapB.length >= 1) ? (mapB[0] & 0xFF) : null;
                Double load = (loadB != null && loadB.length >= 1) ? ((loadB[0] & 0xFF) * 100.0 / 255.0) : null;
                Double absLoad = (absLoadB != null && absLoadB.length >= 2)
                        ? ((((absLoadB[0] & 0xFF) << 8) | (absLoadB[1] & 0xFF)) * 100.0 / 255.0) : null;
                Double tps = (tpsB != null && tpsB.length >= 1) ? ((tpsB[0] & 0xFF) * 100.0 / 255.0) : null;
                Double pedal = (pedB != null && pedB.length >= 1) ? ((pedB[0] & 0xFF) * 100.0 / 255.0) : null;
                Double lamCmd = (lamB != null && lamB.length >= 2)
                        ? ((((lamB[0] & 0xFF) << 8) | (lamB[1] & 0xFF)) * 2.0 / 65536.0) : null;
                Double stft1 = (stft1B != null && stft1B.length >= 1) ? (((stft1B[0] & 0xFF) - 128) * 100.0 / 128.0) : null;
                Double ltft1 = (ltft1B != null && ltft1B.length >= 1) ? (((ltft1B[0] & 0xFF) - 128) * 100.0 / 128.0) : null;
                Double stft2 = (stft2B != null && stft2B.length >= 1) ? (((stft2B[0] & 0xFF) - 128) * 100.0 / 128.0) : null;
                Double ltft2 = (ltft2B != null && ltft2B.length >= 1) ? (((ltft2B[0] & 0xFF) - 128) * 100.0 / 128.0) : null;
                Double ign = (ignB != null && ignB.length >= 1)
                        ? ((ignB[0] & 0xFF) / 2.0 - 64.0)
                        : canState.spkTimeCur;
                Double o2_1 = (o2_1B != null && o2_1B.length >= 1) ? ((o2_1B[0] & 0xFF) * 0.005) : null;
                Double o2_2 = (o2_2B != null && o2_2B.length >= 1) ? ((o2_2B[0] & 0xFF) * 0.005) : null;

                // Poll ECU + TCU DTCs (and fallback 21A0 ATF if C-CAN 0x43F absent) every 5s
                if (now - lastSlowDtcMs >= 5000) {
                    lastSlowDtcMs = now;
                    dtcsActive = readDtcs(0x7E0, 0x7E8, 0x03);
                    dtcsPending = readDtcs(0x7E0, 0x7E8, 0x07);
                    dtcsPermanent = readDtcs(0x7E0, 0x7E8, 0x0A);
                    tcuDtcs = readTcuDtcs();
                    if (!canState.hasCanAtf) {
                        Double kwpAtf = readTcuAtf21A0();
                        if (kwpAtf != null) fallbackAtfC = kwpAtf;
                    }
                }

                Double atfC = canState.atfC != null ? canState.atfC : fallbackAtfC;
                Double slipRpm = (canState.nTcRpm != null) ? (rpm - canState.nTcRpm) : null;
                Double spkRtdTcu = canState.spkRtdTcuPeak;
                int fTcu = canState.fTcuLatched;
                int etcLimp = canState.etcLimpLatched;
                int lMil = canState.lMilLatched;

                Set<String> allDtcs = new LinkedHashSet<>();
                allDtcs.addAll(dtcsActive);
                allDtcs.addAll(dtcsPending);
                allDtcs.addAll(dtcsPermanent);
                allDtcs.addAll(tcuDtcs);

                if (rpm >= 450.0) {
                    if (engineStartedMs == 0) engineStartedMs = now;
                } else {
                    engineStartedMs = 0;
                    lowVoltSince = 0;
                    trimBadSince = 0;
                    bankImbSince = 0;
                    knockBadSince = 0;
                    wotLeanSince = 0;
                    highIdleSince = 0;
                }
                double runSec = engineStartedMs > 0 ? (now - engineStartedMs) / 1000.0 : 0.0;

                String status = "OK";

                // === 7-PILLAR OFFLINE SAFETY ALERTS ===
                // Pillar 1: Critical ECU/TCU DTCs, ETC Limp, TCU Fault
                List<String> critDtcs = new ArrayList<>();
                for (String d : allDtcs) {
                    if (isCriticalDtc(d)) critDtcs.add(d);
                }
                if (!critDtcs.isEmpty() || !tcuDtcs.isEmpty()) {
                    Set<String> merged = new LinkedHashSet<>(critDtcs);
                    merged.addAll(tcuDtcs);
                    String joined = joinList(new ArrayList<>(merged));
                    status = "CRIT_DTC:" + joined;
                    fireAlert(cooldowns, "crit_dtc", true,
                            "[CRITICAL] PARE O CARRO — DTC CRÍTICO!",
                            "Falha ECU/TCU: " + joined + ". Encoste e desligue o motor!");
                } else if (!allDtcs.isEmpty()) {
                    status = "WARN_DTC:" + joinList(new ArrayList<>(allDtcs));
                    fireAlert(cooldowns, "warn_dtc", false,
                            "[WARN] Aviso ECU — DTC detectado",
                            "Código(s): " + joinList(new ArrayList<>(allDtcs)) + " · RPM " + Math.round(rpm));
                }

                if (etcLimp == 1) {
                    status = "CRIT_ETC_LIMP";
                    fireAlert(cooldowns, "crit_etc_limp", true,
                            "[CRITICAL] PARE — LIMP MODE BORBOLETA (ETC)!",
                            "Flag CF_Ems_EtcLimpMod ativada pela ECU! Encoste com segurança.");
                }

                if (fTcu > 0) {
                    status = "CRIT_TCU_FAULT:" + fTcu;
                    fireAlert(cooldowns, "crit_tcu_fault", true,
                            "[CRITICAL] PARE — FALHA NO CÂMBIO A6LF1!",
                            "Flag F_TCU=" + fTcu + " detectada na rede C-CAN!");
                }

                // Pillar 5: Thermal (ECT, Cat Temp, ATF)
                if (ect != null && ect >= 106) {
                    status = "CRIT_ECT:" + ect + "C";
                    fireAlert(cooldowns, "crit_ect", true,
                            "[CRITICAL] PARE O CARRO — SUPERAQUECIMENTO!",
                            "ECT atingiu " + ect + "°C (>= 106°C)! Encoste e desligue o motor!");
                } else if (ect != null && ect >= 101) {
                    fireAlert(cooldowns, "warn_ect", false,
                            "[WARN] Aviso Azera — ECT Alta",
                            "Água em " + ect + "°C. Evite carga forte.");
                }

                if (catTempC != null && catTempC >= 985.0) {
                    status = String.format(Locale.US, "CRIT_CAT:%.0fC", catTempC);
                    fireAlert(cooldowns, "crit_cat", true,
                            "[CRITICAL] ALIVIE — CATALISADOR SUPERAQUECIDO!",
                            String.format(Locale.US, "Cat Temp em %.0f°C (>= 985°C)! Tire o pé!", catTempC));
                } else if (catTempC != null && catTempC >= 965.0) {
                    fireAlert(cooldowns, "warn_cat", false,
                            "[WARN] Cat Temp Elevada",
                            String.format(Locale.US, "Catalisador em %.0f°C.", catTempC));
                }

                if (atfC != null && atfC >= 118.0) {
                    status = String.format(Locale.US, "CRIT_ATF:%.0fC", atfC);
                    fireAlert(cooldowns, "crit_atf", true,
                            "[CRITICAL] PARE — CÂMBIO A6LF1 SUPERAQUECIDO!",
                            String.format(Locale.US, "ATF atingiu %.0f°C (>= 118°C)!", atfC));
                } else if (atfC != null && atfC >= 108.0) {
                    fireAlert(cooldowns, "warn_atf", false,
                            "[WARN] Temperatura ATF Alta",
                            String.format(Locale.US, "Fluido do câmbio A6LF1 em %.0f°C.", atfC));
                }

                // Running engine checks
                if (runSec >= 10.0) {
                    // Pillar 7: Voltage & High Idle
                    if (vbatt != null && (vbatt < 11.8 || vbatt > 15.3)) {
                        if (lowVoltSince == 0) lowVoltSince = now;
                        if (now - lowVoltSince >= 6000) {
                            status = String.format(Locale.US, "CRIT_VBATT:%.2fV", vbatt);
                            fireAlert(cooldowns, "crit_vbatt", true,
                                    "[CRITICAL] PARE O CARRO — TENSÃO ANORMAL!",
                                    String.format(Locale.US, "Tensão em %.2f V com motor ligado!", vbatt));
                        }
                    } else {
                        lowVoltSince = 0;
                    }

                    if (rpm > 2300.0 && speed < 5 && tps != null && tps < 20.0) {
                        if (highIdleSince == 0) highIdleSince = now;
                        if (now - highIdleSince >= 6000) {
                            status = "CRIT_IDLE:" + Math.round(rpm);
                            fireAlert(cooldowns, "crit_idle", true,
                                    "[CRITICAL] PARE O CARRO — LENTA DISPARADA!",
                                    String.format(Locale.US, "RPM %.0f parado com TPS %.1f%%!", rpm, tps));
                        }
                    } else {
                        highIdleSince = 0;
                    }

                    // Pillar 3: Enriched WOT Lean O2 Guard (< 0.78V)
                    double effRl = absLoad != null ? absLoad : (load != null ? load : 0.0);
                    boolean inEnrichedWot = rpm >= 3000.0 && effRl >= 78.0
                            && (mapKpa == null || mapKpa >= 85)
                            && (lamCmd != null && lamCmd <= 0.90);
                    if (inEnrichedWot && ((o2_1 != null && o2_1 < 0.78) || (o2_2 != null && o2_2 < 0.78))) {
                        if (wotLeanSince == 0) wotLeanSince = now;
                        if (now - wotLeanSince >= 1500) {
                            status = String.format(Locale.US, "CRIT_WOT_LEAN:%.2f/%.2fV",
                                    o2_1 != null ? o2_1 : 0.0, o2_2 != null ? o2_2 : 0.0);
                            fireAlert(cooldowns, "crit_wot_lean", true,
                                    "[CRITICAL] TIRE O PÉ — MISTURA POBRE EM WOT!",
                                    String.format(Locale.US, "O2 baixa a %.0f RPM (λ=%.2f): B1=%.2fV B2=%.2fV!",
                                            rpm, lamCmd, o2_1 != null ? o2_1 : 0.0, o2_2 != null ? o2_2 : 0.0));
                        }
                    } else {
                        wotLeanSince = 0;
                    }

                    // Pillar 4: Shift-filtered Knock Guard (suppressed when TCU SPK_RTD_TCU active!)
                    boolean shiftCutActive = (spkRtdTcu != null && Math.abs(spkRtdTcu) >= 0.5);
                    boolean hotIat = (iat != null && iat >= 55);
                    double warnFloor = hotIat ? 11.5 : 17.5;
                    if (!shiftCutActive && rpm >= 4000.0 && effRl >= 78.0 && (mapKpa == null || mapKpa >= 85) && ign != null) {
                        if (ign < 6.0) {
                            if (knockBadSince == 0) knockBadSince = now;
                            if (now - knockBadSince >= 2000) {
                                status = String.format(Locale.US, "CRIT_KNOCK_IGN:%.1f", ign);
                                fireAlert(cooldowns, "crit_knock", true,
                                        "[CRITICAL] ALIVIE — RETARDO SEVERO DE IGNIÇÃO!",
                                        String.format(Locale.US, "Ponto caiu para %.1f° a %.0f RPM / %.0f%% rl (fora de troca).", ign, rpm, effRl));
                            }
                        } else if (ign < warnFloor) {
                            if (knockBadSince == 0) knockBadSince = now;
                            if (now - knockBadSince >= 2000) {
                                status = String.format(Locale.US, "WARN_KNOCK_IGN:%.1f", ign);
                                fireAlert(cooldowns, "warn_knock", false,
                                        "[WARN] Possível Knock Retard em WOT",
                                        String.format(Locale.US, "Ponto em %.1f° a %.0f RPM / ECT %s°C / IAT %s°C.", ign, rpm, String.valueOf(ect), String.valueOf(iat)));
                            }
                        } else {
                            knockBadSince = 0;
                        }
                    } else {
                        knockBadSince = 0;
                    }

                    // Pillar 2: Fuel Trims & Bank Symmetry
                    if (runSec >= 15.0 && (ect == null || ect >= 45)
                            && stft1 != null && ltft1 != null && stft2 != null && ltft2 != null) {
                        double tot1 = stft1 + ltft1;
                        double tot2 = stft2 + ltft2;
                        if (Math.abs(stft1) > 22.0 || Math.abs(stft2) > 22.0
                                || Math.abs(tot1) > 26.0 || Math.abs(tot2) > 26.0) {
                            if (trimBadSince == 0) trimBadSince = now;
                            if (now - trimBadSince >= 10000) {
                                status = String.format(Locale.US, "CRIT_TRIM:%.1f/%.1f", tot1, tot2);
                                fireAlert(cooldowns, "crit_trim", true,
                                        "[CRITICAL] PARE O CARRO — MISTURA FORA DO PADRÃO!",
                                        String.format(Locale.US, "Trims extremos! B1=%+.1f%% | B2=%+.1f%%.", tot1, tot2));
                            }
                        } else {
                            trimBadSince = 0;
                        }

                        if (Math.abs(tot1 - tot2) > 10.0) {
                            if (bankImbSince == 0) bankImbSince = now;
                            if (now - bankImbSince >= 10000) {
                                status = String.format(Locale.US, "CRIT_BANK_IMB:%.1f", tot1 - tot2);
                                fireAlert(cooldowns, "crit_imb", true,
                                        "[CRITICAL] PARE O CARRO — DESBALANCEAMENTO B1/B2!",
                                        String.format(Locale.US, "Diferença >10%% entre bancos! B1=%+.1f%% vs B2=%+.1f%%.", tot1, tot2));
                            }
                        } else {
                            bankImbSince = 0;
                        }
                    }
                }

                // Write full 40-column 7-pillar CSV row
                String tsIso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS", Locale.US).format(new Date(now));
                double elapsedS = (now - tStart) / 1000.0;
                bw.write(String.format(Locale.US,
                        "%s,%.2f,%.1f,%d,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%d,%d,%d,%s,%s,%s,%s,%s,%s,%s,%s\n",
                        tsIso, elapsedS, rpm, speed,
                        ect != null ? String.valueOf(ect) : "",
                        iat != null ? String.valueOf(iat) : "",
                        fmtD(load, "%.1f"),
                        fmtD(absLoad, "%.2f"),
                        mapKpa != null ? String.valueOf(mapKpa) : "",
                        fmtD(tps, "%.1f"),
                        fmtD(pedal, "%.1f"),
                        fmtD(stft1, "%.2f"),
                        fmtD(ltft1, "%.2f"),
                        fmtD(stft2, "%.2f"),
                        fmtD(ltft2, "%.2f"),
                        fmtD(lamCmd, "%.3f"),
                        fmtD(ign, "%.2f"),
                        fmtD(o2_1, "%.3f"),
                        fmtD(o2_2, "%.3f"),
                        fmtD(catTempC, "%.1f"),
                        fmtD(vbatt, "%.2f"),
                        canState.tcuGear != null ? String.valueOf(canState.tcuGear) : "",
                        fmtD(atfC, "%.1f"),
                        fmtD(canState.nTcRpm, "%.1f"),
                        fmtD(slipRpm, "%.1f"),
                        fmtD(spkRtdTcu, "%.2f"),
                        fmtD(canState.tqiPct, "%.1f"),
                        fmtD(canState.tqiTcuPct, "%.1f"),
                        fmtD(canState.etlTcuNm, "%.0f"),
                        fTcu,
                        etcLimp,
                        lMil,
                        fmtD(canState.altDutyPct, "%.1f"),
                        fmtD(canState.tempFuelC, "%.1f"),
                        cvn,
                        joinList(dtcsActive),
                        joinList(dtcsPending),
                        joinList(dtcsPermanent),
                        joinList(tcuDtcs),
                        status
                ));
                canState.resetWindowLatches();
                sampleCount++;
                cycle++;
                if (sampleCount % 4 == 0) bw.flush();

                // Update live fields
                lastRpm = rpm;
                lastSpeed = speed;
                if (ect != null) lastEct = ect;
                if (atfC != null) lastAtf = (int) Math.round(atfC);
                if (vbatt != null) lastVbatt = vbatt;
                if (stft1 != null) lastStft1 = stft1;
                if (stft2 != null) lastStft2 = stft2;
                if (ltft1 != null) lastLtft1 = ltft1;
                if (ltft2 != null) lastLtft2 = ltft2;
                if (ign != null) lastTiming = ign;
                lastDtcCount = allDtcs.size();

                liveSummary = String.format(Locale.US,
                        "#%d · %.0f RPM · %d km/h · ECT %d°C · ATF %s · LT %+.1f/%+.1f%% · %.1f° · %.2fV · %d DTC · CAN %d",
                        sampleCount, rpm, speed, lastEct,
                        lastAtf > -50 ? (lastAtf + "°C") : "—",
                        lastLtft1, lastLtft2, lastTiming, lastVbatt, lastDtcCount, canState.passiveFrameCount);

                if (now - lastNotifMs >= 1500) {
                    lastNotifMs = now;
                    cb.onStatusNotification("" + liveSummary);
                    cb.onUiUpdate();
                }

                Thread.sleep(80);
            }
        } catch (InterruptedException ignored) {
        } catch (Exception e) {
            cb.onLog("ERRO RoadTestLogger: " + e.getMessage());
        } finally {
            try { if (bw != null) { bw.flush(); bw.close(); } } catch (Exception ignored) {}
            if (channelOpen) {
                try {
                    JSONObject dc = new JSONObject();
                    dc.put("op", "disconnect");
                    dc.put("channel_id", 5);
                    driver.handleRpc(dc);
                } catch (Exception ignored) {}
            }
            active = false;
            cb.onLog("Teste de Rua encerrado — " + sampleCount + " amostras (C-CAN " + canState.passiveFrameCount + " frames) em " + currentCsvName);
            cb.onUiUpdate();
        }
    }

    private static String fmtD(Double v, String pattern) {
        return v != null ? String.format(Locale.US, pattern, v) : "";
    }

    private boolean addPassFilter(int canId) {
        try {
            byte[] pat = new byte[]{
                    (byte) ((canId >> 24) & 0xFF),
                    (byte) ((canId >> 16) & 0xFF),
                    (byte) ((canId >> 8) & 0xFF),
                    (byte) (canId & 0xFF)
            };
            JSONObject r = driver.handleRpc(new JSONObject()
                    .put("op", "start_filter")
                    .put("channel_id", 5)
                    .put("filter_type", 1)
                    .put("mask", Base64.encodeToString(new byte[]{(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF}, Base64.NO_WRAP))
                    .put("pattern", Base64.encodeToString(pat, Base64.NO_WRAP))
                    .put("flow_control", ""));
            return r.optInt("status", -1) == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean openCan500k() {
        try {
            JSONObject r1 = driver.handleRpc(new JSONObject().put("op", "open"));
            if (r1.optInt("status", -1) != 0) return false;
            JSONObject r2 = driver.handleRpc(new JSONObject()
                    .put("op", "connect").put("protocol", 5).put("flags", 0).put("baud", 500000));
            if (r2.optInt("status", -1) != 0) return false;
            // Required: ECU OBD2 0x7E8
            if (!addPassFilter(0x7E8)) return false;
            // Best-effort: TCU OBD2/KWP 0x7E9 + 5 validated 50 Hz C-CAN broadcast IDs (total 7 filters <= 10 Tactrix HW slots)
            addPassFilter(0x7E9);
            addPassFilter(CAN_ID_EMS_H12);
            addPassFilter(CAN_ID_EMS16);
            addPassFilter(CAN_ID_TCU11);
            addPassFilter(CAN_ID_TCU12);
            addPassFilter(CAN_ID_EMS14);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Decodes validated Azera HG C-CAN broadcast frames (azera_hg.dbc, little-endian @1+). */
    private void decodePassiveCanFrame(int canId, byte[] raw) {
        if (raw.length < 12) return;
        int d0 = raw[4] & 0xFF, d1 = raw[5] & 0xFF, d2 = raw[6] & 0xFF, d3 = raw[7] & 0xFF;
        int d4 = raw[8] & 0xFF, d5 = raw[9] & 0xFF, d6 = raw[10] & 0xFF, d7 = raw[11] & 0xFF;
        switch (canId) {
            case CAN_ID_EMS_H12: // 0x18F
                canState.passiveFrameCount++;
                if (((d4 >> 7) & 1) == 1) canState.etcLimpLatched = 1;
                break;
            case CAN_ID_EMS16: // 0x260
                canState.passiveFrameCount++;
                canState.tqiPct = d1 * 0.390625;
                canState.spkTimeCur = d6 * 0.375 - 35.625;
                break;
            case CAN_ID_TCU11: // 0x43F
                canState.passiveFrameCount++;
                int ftcu = (d1 >> 4) & 0x03;
                if (ftcu > canState.fTcuLatched) canState.fTcuLatched = ftcu;
                canState.tqiTcuPct = d3 * 0.390625;
                double atf = d4 - 40.0;
                if (atf >= -20.0 && atf <= 180.0) {
                    canState.atfC = atf;
                    canState.hasCanAtf = true;
                }
                canState.nTcRpm = ((d6 << 8) | d5) * 0.25;
                break;
            case CAN_ID_TCU12: // 0x440
                canState.passiveFrameCount++;
                canState.etlTcuNm = d0 * 2.0;
                canState.tcuGear = d1 & 0x0F;
                double rtd = d4 * 0.375 - 23.625;
                if (canState.spkRtdTcuPeak == null || Math.abs(rtd) > Math.abs(canState.spkRtdTcuPeak)) {
                    canState.spkRtdTcuPeak = rtd;
                }
                break;
            case CAN_ID_EMS14: // 0x545
                canState.passiveFrameCount++;
                if (((d0 >> 1) & 1) == 1) canState.lMilLatched = 1;
                canState.altDutyPct = d1 * 0.4;
                canState.tempFuelC = d7 * 0.75 - 48.0;
                break;
            default:
                break;
        }
    }

    private void drainPassiveCan() {
        try {
            JSONObject rx = driver.handleRpc(new JSONObject()
                    .put("op", "read_msgs").put("channel_id", 5).put("max_msgs", 64).put("timeout", 5));
            JSONArray msgs = rx.optJSONArray("msgs");
            if (msgs == null) return;
            for (int i = 0; i < msgs.length(); i++) {
                JSONObject mo = msgs.optJSONObject(i);
                if (mo == null) continue;
                byte[] raw = Base64.decode(mo.optString("DataB64", ""), Base64.DEFAULT);
                if (raw.length < 12) continue;
                int canId = ((raw[0] & 0xFF) << 24) | ((raw[1] & 0xFF) << 16) | ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
                if (canId != 0x7E8 && canId != 0x7E9) {
                    decodePassiveCanFrame(canId, raw);
                }
            }
        } catch (Exception ignored) { }
    }

    private boolean sendCan(int canId, byte[] data8) {
        try {
            byte[] frame = new byte[12];
            frame[0] = (byte) ((canId >> 24) & 0xFF);
            frame[1] = (byte) ((canId >> 16) & 0xFF);
            frame[2] = (byte) ((canId >> 8) & 0xFF);
            frame[3] = (byte) (canId & 0xFF);
            System.arraycopy(data8, 0, frame, 4, Math.min(8, data8.length));
            JSONObject m = new JSONObject()
                    .put("ProtocolID", 5)
                    .put("TxFlags", 0)
                    .put("DataB64", Base64.encodeToString(frame, Base64.NO_WRAP));
            JSONObject req = new JSONObject()
                    .put("op", "write_msgs")
                    .put("channel_id", 5)
                    .put("timeout", 300)
                    .put("msgs", new JSONArray().put(m));
            return driver.handleRpc(req).optInt("status", -1) == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private byte[] queryIsotp(int txId, int rxId, byte[] reqBytes, int timeoutMs) {
        byte[] sf = new byte[8];
        sf[0] = (byte) reqBytes.length;
        System.arraycopy(reqBytes, 0, sf, 1, Math.min(7, reqBytes.length));
        if (!sendCan(txId, sf)) return null;

        int expSid = (reqBytes[0] + 0x40) & 0xFF;
        long deadline = System.currentTimeMillis() + timeoutMs;
        int mfTotal = 0;
        int expectedSn = 1;
        ByteArrayOutputStream mfBuf = new ByteArrayOutputStream();

        while (System.currentTimeMillis() < deadline && active) {
            try {
                JSONObject rx = driver.handleRpc(new JSONObject()
                        .put("op", "read_msgs").put("channel_id", 5).put("max_msgs", 64).put("timeout", 75));
                JSONArray msgs = rx.optJSONArray("msgs");
                if (msgs == null) continue;
                for (int i = 0; i < msgs.length(); i++) {
                    JSONObject mo = msgs.optJSONObject(i);
                    if (mo == null) continue;
                    byte[] raw = Base64.decode(mo.optString("DataB64", ""), Base64.DEFAULT);
                    if (raw.length < 12) continue;
                    int canId = ((raw[0] & 0xFF) << 24) | ((raw[1] & 0xFF) << 16) | ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
                    if (canId != rxId) {
                        if (canId != 0x7E8 && canId != 0x7E9) {
                            decodePassiveCanFrame(canId, raw);
                        }
                        continue;
                    }
                    int pci = raw[4] & 0xF0;
                    if (pci == 0x00) {
                        int ln = raw[4] & 0x0F;
                        if (ln <= 0 || ln > 7) continue;
                        if ((raw[5] & 0xFF) == 0x7F && ln >= 3 && raw[6] == reqBytes[0]) {
                            // F-17: NRC 0x78 (ResponsePending) means ECU is busy — extend deadline instead of failing!
                            if ((raw[7] & 0xFF) == 0x78) {
                                deadline = Math.max(deadline, System.currentTimeMillis() + 1500);
                                continue;
                            }
                            return null;
                        }
                        if ((raw[5] & 0xFF) != expSid) continue;
                        if (reqBytes.length >= 2 && ln >= 2 && raw[6] != reqBytes[1]) continue;
                        byte[] out = new byte[ln];
                        System.arraycopy(raw, 5, out, 0, ln);
                        return out;
                    } else if (pci == 0x10) {
                        mfTotal = ((raw[4] & 0x0F) << 8) | (raw[5] & 0xFF);
                        mfBuf.reset();
                        mfBuf.write(raw, 6, 6);
                        expectedSn = 1;
                        byte[] cur = mfBuf.toByteArray();
                        if (cur.length > 0 && (cur[0] & 0xFF) == expSid) {
                            sendCan(txId, new byte[]{0x30, 0x00, 0x00, 0, 0, 0, 0, 0});
                            deadline = System.currentTimeMillis() + 500;
                        } else {
                            mfTotal = 0;
                        }
                    } else if (pci == 0x20 && mfTotal > 0) {
                        // F-17: Verify 4-bit ISO-TP Consecutive Frame sequence number (0x21..0x2F, wrapping to 0x20)
                        int sn = raw[4] & 0x0F;
                        if (sn != expectedSn) {
                            mfTotal = 0;
                            mfBuf.reset();
                            continue;
                        }
                        expectedSn = (expectedSn + 1) & 0x0F;
                        mfBuf.write(raw, 5, 7);
                        if (mfBuf.size() >= mfTotal) {
                            byte[] full = mfBuf.toByteArray();
                            byte[] out = new byte[mfTotal];
                            System.arraycopy(full, 0, out, 0, mfTotal);
                            return out;
                        }
                    }
                }
            } catch (Exception ignored) { }
        }
        return null;
    }

    private byte[] readPid(int pid) {
        byte[] resp = queryIsotp(0x7E0, 0x7E8, new byte[]{0x01, (byte) pid}, 200);
        if (resp != null && resp.length >= 3 && (resp[0] & 0xFF) == 0x41 && (resp[1] & 0xFF) == pid) {
            byte[] val = new byte[resp.length - 2];
            System.arraycopy(resp, 2, val, 0, val.length);
            return val;
        }
        return null;
    }

    private String readCvn() {
        byte[] resp = queryIsotp(0x7E0, 0x7E8, new byte[]{0x09, 0x06}, 550);
        if (resp != null && resp.length >= 7 && (resp[0] & 0xFF) == 0x49 && (resp[1] & 0xFF) == 0x06) {
            return String.format(Locale.US, "%02X%02X%02X%02X",
                    resp[3] & 0xFF, resp[4] & 0xFF, resp[5] & 0xFF, resp[6] & 0xFF);
        }
        return "";
    }

    private Double readTcuAtf21A0() {
        byte[] resp = queryIsotp(0x7E1, 0x7E9, new byte[]{0x21, (byte) 0xA0}, 450);
        if (resp != null && resp.length > 15 && (resp[0] & 0xFF) == 0x61 && (resp[1] & 0xFF) == 0xA0) {
            double atf = (resp[15] & 0xFF) - 40.0;
            if (atf >= -20.0 && atf <= 180.0) return atf;
        }
        return null;
    }

    private List<String> readTcuDtcs() {
        Set<String> s = new LinkedHashSet<>();
        s.addAll(readDtcs(0x7E1, 0x7E9, 0x03));
        s.addAll(readDtcs(0x7E1, 0x7E9, 0x07));
        return new ArrayList<>(s);
    }

    private List<String> readDtcs(int txId, int rxId, int mode) {
        List<String> out = new ArrayList<>();
        byte[] resp = queryIsotp(txId, rxId, new byte[]{(byte) mode}, 360);
        if (resp == null || resp.length < 2 || (resp[0] & 0xFF) != ((mode + 0x40) & 0xFF)) return out;
        for (int i = 2; i + 1 < resp.length; i += 2) {
            int b1 = resp[i] & 0xFF;
            int b2 = resp[i + 1] & 0xFF;
            if (b1 == 0 && b2 == 0) continue;
            String[] pfx = {"P", "C", "B", "U"};
            String code = String.format(Locale.US, "%s%d%X%X%X",
                    pfx[(b1 >> 6) & 3], (b1 >> 4) & 3, b1 & 0xF, (b2 >> 4) & 0xF, b2 & 0xF);
            out.add(code);
        }
        return out;
    }

    private static boolean isCriticalDtc(String code) {
        for (String p : CRITICAL_DTC_PREFIXES) {
            if (code.startsWith(p)) return true;
        }
        return false;
    }

    private static String joinList(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(';');
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private void fireAlert(Map<String, Long> cooldowns, String key, boolean critical, String title, String msg) {
        long now = System.currentTimeMillis();
        long cd = critical ? 10000L : 30000L;
        Long prev = cooldowns.get(key);
        if (prev != null && (now - prev) < cd) return;
        cooldowns.put(key, now);

        lastAlertLevel = critical ? "crit" : "warn";
        lastAlertText = title + " — " + msg;
        cb.onLog((critical ? "[CRÍTICO] " : "[AVISO] ") + title + " | " + msg);
        postSafetyAlert(title, msg, critical, critical ? CRIT_NOTIF_ID : WARN_NOTIF_ID);
        if (critical) {
            playAlarmAndVibrate();
        }
        cb.onUiUpdate();
    }

    private void createAlertChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                    ALERT_CHANNEL_ID, "ECU Critical Safety Alerts", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("Audible and vibration alerts during offline OBD/CAN monitoring.");
            ch.enableVibration(true);
            ch.setVibrationPattern(new long[]{0, 450, 180, 450, 180, 700});
            AudioAttributes aa = new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ALARM)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build();
            ch.setSound(RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM), aa);
            NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }

    private void postSafetyAlert(String title, String body, boolean critical, int notifId) {
        try {
            Intent open = new Intent(ctx, MainActivity.class);
            PendingIntent pi = PendingIntent.getActivity(
                    ctx, notifId, open, Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_IMMUTABLE : 0);
            Notification.Builder b = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(ctx, ALERT_CHANNEL_ID)
                    : new Notification.Builder(ctx);
            b.setContentTitle(title)
                    .setContentText(body)
                    .setStyle(new Notification.BigTextStyle().bigText(body))
                    .setSmallIcon(critical ? android.R.drawable.ic_dialog_alert : android.R.drawable.ic_dialog_info)
                    .setAutoCancel(true)
                    .setContentIntent(pi);
            if (Build.VERSION.SDK_INT < 26) {
                b.setPriority(Notification.PRIORITY_MAX);
            }
            NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(notifId, b.build());
        } catch (Exception ignored) { }
    }

    @SuppressWarnings("deprecation")
    private void playAlarmAndVibrate() {
        // Run audio/vibration asynchronously so Thread.sleep NEVER stalls the 50 Hz CAN/OBD telemetry loop
        Thread audioThread = new Thread(() -> {
            try {
                Vibrator v = (Vibrator) ctx.getSystemService(Context.VIBRATOR_SERVICE);
                if (v != null && v.hasVibrator()) {
                    long[] pattern = new long[]{0, 500, 150, 500, 150, 800};
                    if (Build.VERSION.SDK_INT >= 26) {
                        v.vibrate(VibrationEffect.createWaveform(pattern, -1));
                    } else {
                        v.vibrate(pattern, -1);
                    }
                }
            } catch (Exception ignored) { }
            try {
                ToneGenerator tg = new ToneGenerator(AudioManager.STREAM_ALARM, 100);
                try {
                    for (int i = 0; i < 3; i++) {
                        tg.startTone(ToneGenerator.TONE_CDMA_ALERT_CALL_GUARD, 300);
                        Thread.sleep(420);
                    }
                } finally {
                    tg.release();
                }
            } catch (Exception ignored) { }
        }, "ROTP-AlarmAudio");
        audioThread.setDaemon(true);
        audioThread.start();
    }
}
