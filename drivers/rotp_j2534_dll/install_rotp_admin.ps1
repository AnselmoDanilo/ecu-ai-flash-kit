#Requires -Version 5.1
param(
    [string]$PcmFlashExe = "",
    [string]$PcmFlashDir = ""
)
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Solicitando permissao de Administrador (UAC)..." -ForegroundColor Yellow
    # NB-10: Quote $PSCommandPath safely for paths containing spaces and forward PCMFLASH_EXE/PCMFLASH_DIR across UAC
    $fwdExe = if ($PcmFlashExe) { $PcmFlashExe } else { [string]$env:PCMFLASH_EXE }
    $fwdDir = if ($PcmFlashDir) { $PcmFlashDir } else { [string]$env:PCMFLASH_DIR }
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
    if ($fwdExe) { $argList += @("-PcmFlashExe", "`"$fwdExe`"") }
    if ($fwdDir) { $argList += @("-PcmFlashDir", "`"$fwdDir`"") }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

$src = Join-Path $PSScriptRoot "build"
$dst = "C:\ROTP_J2534"
New-Item -ItemType Directory -Force -Path $dst | Out-Null

foreach ($f in @("ROTPPhoneJ2534.dll", "ROTPBridgeCore.dll", "TestROTPJ2534.exe", "rotp_j2534.ini")) {
    Copy-Item -Force (Join-Path $src $f) (Join-Path $dst $f)
}
$pcmDirs = @("C:\Program Files (x86)\PCMflash", "C:\Program Files\PCMflash", "C:\PCMflash")
if ($env:PCMFLASH_DIR) { $pcmDirs += $env:PCMFLASH_DIR }
if ($PcmFlashDir) { $pcmDirs += $PcmFlashDir }
$effExe = if ($PcmFlashExe) { $PcmFlashExe } else { [string]$env:PCMFLASH_EXE }
if ($effExe) {
    $exeParent = Split-Path -Parent $effExe
    if ($exeParent) { $pcmDirs += $exeParent }
}
$pcmDirs = $pcmDirs | Select-Object -Unique
foreach ($pcmDir in $pcmDirs) {
    if (Test-Path $pcmDir) {
        Copy-Item -Force (Join-Path $src "ROTPBridgeCore.dll") (Join-Path $pcmDir "ROTPBridgeCore.dll")
        Copy-Item -Force (Join-Path $src "rotp_j2534.ini") (Join-Path $pcmDir "rotp_j2534.ini")
    }
}

Write-Host "[1/2] Registrando J2534 PassThru 32-bit no Windows..." -ForegroundColor Cyan
$regPath = "HKLM:\SOFTWARE\WOW6432Node\PassThruSupport.04.04\Tactrix_OpenPort2_ROTP_Phone"
New-Item -Path $regPath -Force | Out-Null
New-ItemProperty -Path $regPath -Name "Name" -Value "Tactrix OpenPort 2.0 (ROTP Phone Tunnel)" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $regPath -Name "Vendor" -Value "ROTP Edge Bridge" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $regPath -Name "FunctionLibrary" -Value "$dst\ROTPPhoneJ2534.dll" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $regPath -Name "ConfigApplication" -Value "" -PropertyType String -Force | Out-Null
foreach ($proto in @("CAN", "ISO15765", "ISO9141", "ISO14230")) {
    New-ItemProperty -Path $regPath -Name $proto -Value 1 -PropertyType DWord -Force | Out-Null
}

Write-Host "[2/2] Liberando Firewall Windows (TCP 9254 apenas LAN Privada)..." -ForegroundColor Cyan
Remove-NetFirewallRule -DisplayName "ROTP Tunnel Hub 9254 (LAN)" -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName "ROTP Tunnel Hub 9254 (LAN)" -Direction Inbound -Protocol TCP -LocalPort 9254 -Profile Private -RemoteAddress LocalSubnet -Action Allow | Out-Null

Write-Host "`n[OK] Instalacao concluida com sucesso!" -ForegroundColor Green
Get-ChildItem $dst | Select-Object Name, Length | Format-Table -AutoSize
Get-ItemProperty $regPath | Select-Object Name, FunctionLibrary | Format-List
Read-Host "Pressione Enter para fechar"
