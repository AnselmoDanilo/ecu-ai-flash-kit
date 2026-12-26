@echo off
title ROTP v1.1 — Hub Resiliente & Cockpit de Leitura/Gravacao ECU (Porta 9254)
cd /d "%~dp0\.."

echo =========================================================================
echo   INICIANDO ROTP v1.1 HUB (LEITURA/GRAVACAO REMOTA SEGURA DE ECU)
echo =========================================================================
echo   Dica de seguranca: defina ROTP_AUTH_TOKEN antes de rodar em Wi-Fi compartilhado.

:: Inicia servidor ADB local se disponivel no PATH ou ANDROID_HOME
where adb >nul 2>&1 && start "" /B adb start-server >nul 2>&1

:: Verifica flash_active, write_armed, active_job e uds_session_mode antes de encerrar porta 9254 (F-15/NB-09)
powershell -NoProfile -Command "$c = Get-NetTCPConnection -LocalPort 9254 -State Listen -ErrorAction SilentlyContinue; if ($c) { $tok = $env:ROTP_AUTH_TOKEN; if (-not $tok) { $tf = Join-Path $env:LOCALAPPDATA 'ROTP_J2534\session_token'; if (Test-Path $tf) { $tok = (Get-Content $tf -Raw).Trim() } }; $hdrs = @{}; if ($tok) { $hdrs['X-ROTP-Token'] = $tok }; try { $st = Invoke-RestMethod -Uri 'http://127.0.0.1:9254/api/status' -Headers $hdrs -TimeoutSec 2; $udsMode = 1; if ($st.client_telemetry -and $st.client_telemetry.uds_session_mode) { $udsMode = [int]$st.client_telemetry.uds_session_mode }; if ($st.flash_active -eq $true -or $st.write_armed -eq $true -or $st.active_job -ne $null -or $udsMode -ne 1) { Write-Error 'ABORTADO: Operacao sensivel ativa na porta 9254 (flash_active/write_armed/active_job/uds_session_mode)! Nao interrompa o tunel.'; exit 2 } } catch { if ($env:ROTP_FORCE_KILL -ne '1') { Write-Error 'ABORTADO: Instancia existente na porta 9254 nao pode confirmar estado ocioso seguro. Defina ROTP_FORCE_KILL=1 se tiver certeza.'; exit 2 } }; $c | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue } }"
if errorlevel 2 (
    echo [ERRO] Nao foi seguro reiniciar a porta 9254. Verifique se ha gravacao em andamento.
    pause
    exit /b 2
)

python server\tunnel_hub.py
pause
