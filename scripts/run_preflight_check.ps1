$ErrorActionPreference = "Continue"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$headers = @{}
$authToken = $env:ROTP_AUTH_TOKEN
if (-not $authToken) {
    $tokFile = Join-Path $env:LOCALAPPDATA "ROTP_J2534\session_token"
    if (Test-Path $tokFile) {
        $authToken = (Get-Content $tokFile -Raw).Trim()
    }
}
if ($authToken) {
    $headers["X-ROTP-Token"] = $authToken
}

Write-Host "=========================================================================" -ForegroundColor Cyan
Write-Host "  AUDITORIA COMPLETA DE PRONTIDAO — PRE-FLIGHT (TUNEL + PCMFLASH)" -ForegroundColor Cyan
Write-Host "=========================================================================" -ForegroundColor Cyan

# 1. Host Inventory (Dongle, PCMflash, J2534 Registry, 2.0 MB Binaries)
$invRaw = python (Join-Path $root "server\pcmflash_controller.py")
$inv = $invRaw | ConvertFrom-Json

Write-Host "`n[1/5] Hardware & Drivers no PC Windows:" -ForegroundColor Yellow
Write-Host ("  • PCMflash              : " + $(if ($inv.pcmflash_exe -and $inv.pcmflash_exe -ne "None") { "OK ($($inv.pcmflash_exe))" } else { "AUSENTE (defina PCMFLASH_EXE)" })) -ForegroundColor $(if ($inv.pcmflash_exe -and $inv.pcmflash_exe -ne "None") { "Green" } else { "Red" })
Write-Host ("  • Dongle USB Licenca    : " + $(if ($inv.dongle.present) { "OK (Detectado)" } else { "NAO DETECTADO" })) -ForegroundColor $(if ($inv.dongle.present) { "Green" } else { "Red" })
Write-Host ("  • Driver ROTP J2534 DLL : " + $(if ($inv.j2534.rotp_registered) { "OK (Registrado)" } else { "PENDENTE -> Execute drivers\rotp_j2534_dll\install_rotp_admin.bat" })) -ForegroundColor $(if ($inv.j2534.rotp_registered) { "Green" } else { "Yellow" })

$fw = Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'ROTP|9254' }
Write-Host ("  • Regra Firewall 9254   : " + $(if ($fw) { "OK ($($fw.DisplayName))" } else { "PENDENTE -> Criada pelo install_rotp_admin.bat" })) -ForegroundColor $(if ($fw) { "Green" } else { "Yellow" })

# 2. Binary Forensic Gate
Write-Host "`n[2/5] Auditoria Forense de Binarios 2.0 MB (TC1767):" -ForegroundColor Yellow
foreach ($b in $inv.verified_bins) {
    $stTxt = if ($b.ok) { "OK ($($b.checksums_valid)/62 cks · SHA $($b.sha256_short))" } else { "ERRO: $($b.errors -join '; ')" }
    Write-Host ("  • $($b.label): $stTxt") -ForegroundColor $(if ($b.ok) { "Green" } else { "Red" })
}

# 3. Hub & Mobile Edge Live Status
Write-Host "`n[3/5] Hub ROTP v1.1 (http://127.0.0.1:9254) & Borda Android:" -ForegroundColor Yellow
try {
    $st = Invoke-RestMethod "http://127.0.0.1:9254/api/status" -Headers $headers -TimeoutSec 3
    Write-Host ("  • Hub ROTP v1.1         : ONLINE ($($st.active_backend))") -ForegroundColor Green
    Write-Host ("  • Smartphone Conectado  : $($st.client_connected) ($($st.client_addr))") -ForegroundColor $(if ($st.client_connected) { "Green" } else { "Red" })
    Write-Host ("  • Interlock Seguranca   : " + $(if ($st.write_armed) { "ARMADO (WRITE)" } else { "READ_ONLY (Seguro)" })) -ForegroundColor Cyan

    if ($st.client_connected) {
        Write-Host "`n[4/5] Executando Pre-Flight (100 pings LAN + VBATT)..." -ForegroundColor Yellow
        $pf = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:9254/api/preflight" -Headers $headers -ContentType "application/json" -Body '{"pings":100}' -TimeoutSec 15
        Write-Host ("  • Gate Final            : $($pf.gate_status)") -ForegroundColor $(if ($pf.gate_status -match "GREEN") { "Green" } elseif ($pf.gate_status -eq "YELLOW") { "Yellow" } else { "Red" })
        Write-Host ("  • RTT avg / p95 / jitter: $($pf.preflight.rtt_avg_ms) ms / $($pf.preflight.rtt_p95_ms) ms / $($pf.preflight.jitter_ms) ms")
        Write-Host ("  • Perda de Pacotes      : $($pf.preflight.loss_pct)%")
        Write-Host ("  • Bateria Carro (VBATT) : $($pf.vbatt_v) V")
        Write-Host ("  • Motivos               : $($pf.gate_reasons -join ' | ')")

        if ($st.client_telemetry.usb_open -and (Test-Path "C:\ROTP_J2534\TestROTPJ2534.exe")) {
            Write-Host "`n[5/5] Smoke Test 32-bit DLL (TestROTPJ2534.exe)..." -ForegroundColor Yellow
            & "C:\ROTP_J2534\TestROTPJ2534.exe"
        }
    }
} catch {
    Write-Host "  • Hub ROTP v1.1         : OFFLINE -> Execute scripts\start_rotp_server.bat" -ForegroundColor Red
}
