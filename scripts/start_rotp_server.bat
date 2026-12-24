@echo off
title ROTP v1.1 — Hub Resiliente & Cockpit de Leitura/Gravacao ECU (Porta 9254)
cd /d "%~dp0\.."

echo =========================================================================
echo   INICIANDO ROTP v1.1 HUB (LEITURA/GRAVACAO REMOTA SEGURA DE ECU)
echo =========================================================================
echo   Dica de seguranca: defina ROTP_AUTH_TOKEN antes de rodar em Wi-Fi compartilhado.

:: Inicia servidor ADB local se disponivel no PATH ou ANDROID_HOME
where adb >nul 2>&1 && start "" /B adb start-server >nul 2>&1

:: Encerra instancia anterior na porta 9254
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 9254 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"

python server\tunnel_hub.py
pause
