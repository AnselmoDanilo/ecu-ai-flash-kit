$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outDir = Join-Path $dir "build"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$fw = "C:\Windows\Microsoft.NET\Framework\v4.0.30319"
$csc = Join-Path $fw "csc.exe"
$ilasm = Join-Path $fw "ilasm.exe"

$outCore = Join-Path $outDir "ROTPBridgeCore.dll"
$srcCore = Join-Path $dir "ROTPBridgeCore.cs"
$outDll  = Join-Path $outDir "ROTPPhoneJ2534.dll"
$srcIl   = Join-Path $dir "ROTPPhoneJ2534.il"
$outTest = Join-Path $outDir "TestROTPJ2534.exe"
$srcTest = Join-Path $dir "TestROTPJ2534.cs"

Write-Host "[1/3] Compiling ROTPBridgeCore.dll (x86)..."
& $csc /nologo /target:library /platform:x86 /optimize+ `
    /reference:System.Web.Extensions.dll `
    "/out:$outCore" `
    "$srcCore"
if ($LASTEXITCODE -ne 0) { throw "csc ROTPBridgeCore failed" }

Write-Host "[2/3] Assembling ROTPPhoneJ2534.dll (x86 stdcall PassThru exports)..."
& $ilasm /nologo /quiet /dll `
    "/output=$outDll" `
    "$srcIl"
if ($LASTEXITCODE -ne 0) { throw "ilasm ROTPPhoneJ2534 failed" }

Write-Host "[3/3] Compiling TestROTPJ2534.exe (x86 smoke-test)..."
& $csc /nologo /target:exe /platform:x86 /optimize+ `
    "/out:$outTest" `
    "$srcTest"
if ($LASTEXITCODE -ne 0) { throw "csc TestROTPJ2534 failed" }

"http://127.0.0.1:9254/" | Set-Content -Encoding UTF8 (Join-Path $outDir "rotp_j2534.ini")
Get-ChildItem $outDir | Select-Object Name, Length | Format-Table -AutoSize
Write-Host "[OK] Build concluido em: $outDir"
