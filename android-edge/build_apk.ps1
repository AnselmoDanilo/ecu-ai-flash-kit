$ErrorActionPreference = "Stop"
$projDir = Split-Path -Parent $MyInvocation.MyCommand.Path

$sdkDir = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { Join-Path $env:LOCALAPPDATA "Android\Sdk" }
if (!(Test-Path $sdkDir)) { throw "Android SDK não encontrado. Defina ANDROID_HOME ou instale o Android SDK." }

$btRoot = Join-Path $sdkDir "build-tools"
$buildTools = (Get-ChildItem -Directory $btRoot | Sort-Object Name -Descending | Select-Object -First 1).FullName
$platRoot = Join-Path $sdkDir "platforms"
$androidJar = Join-Path ((Get-ChildItem -Directory $platRoot | Sort-Object Name -Descending | Select-Object -First 1).FullName) "android.jar"

$jdkBin = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME "bin" } else { Split-Path -Parent (Get-Command javac.exe).Source }
$javac = Join-Path $jdkBin "javac.exe"
$keytool = Join-Path $jdkBin "keytool.exe"

$aapt2 = Join-Path $buildTools "aapt2.exe"
$d8 = Join-Path $buildTools "d8.bat"
$zipalign = Join-Path $buildTools "zipalign.exe"
$apksigner = Join-Path $buildTools "apksigner.bat"

Push-Location $projDir
try {
    $buildDir = "build_fast"
    $outApk = "ROTP-Cockpit-debug.apk"
    if (Test-Path $buildDir) { Remove-Item -Recurse -Force $buildDir }
    New-Item -ItemType Directory -Force -Path "$buildDir\compiled_res", "$buildDir\gen", "$buildDir\classes", "$buildDir\dex" | Out-Null

    Write-Host "[1/5] Compiling resources (aapt2)..."
    & $aapt2 compile --dir "app\src\main\res" -o "$buildDir\compiled_res\res.zip"
    if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }

    & $aapt2 link `
        -I $androidJar `
        --manifest "app\src\main\AndroidManifest.xml" `
        --java "$buildDir\gen" `
        --min-sdk-version 29 `
        --target-sdk-version 35 `
        -o "$buildDir\unaligned.apk" `
        "$buildDir\compiled_res\res.zip"
    if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

    Write-Host "[2/5] Compiling Java sources (javac --release 11)..."
    $javaFiles = @(Get-ChildItem -Recurse -Filter "*.java" "$buildDir\gen" | ForEach-Object { $_.FullName })
    $javaFiles += @(Get-ChildItem -Recurse -Filter "*.java" "app\src\main\java" | ForEach-Object { $_.FullName })
    & $javac --release 11 -encoding UTF-8 -cp $androidJar -d "$buildDir\classes" @javaFiles
    if ($LASTEXITCODE -ne 0) { throw "javac failed" }

    Write-Host "[3/5] Converting bytecode to DEX (d8)..."
    $classFiles = @(Get-ChildItem -Recurse -Filter "*.class" "$buildDir\classes" | ForEach-Object { $_.FullName })
    & $d8 --lib $androidJar --min-api 29 --output "$buildDir\dex" @classFiles
    if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

    Write-Host "[4/5] Packaging classes.dex & aligning APK (zipalign)..."
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zipPath = Join-Path $projDir "$buildDir\unaligned.apk"
    $dexPath = Join-Path $projDir "$buildDir\dex\classes.dex"
    $zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        $existing = $zip.GetEntry("classes.dex")
        if ($existing) { $existing.Delete() }
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $dexPath, "classes.dex", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
    } finally {
        $zip.Dispose()
    }

    & $zipalign -f 4 "$buildDir\unaligned.apk" "$buildDir\aligned.apk"
    if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

    Write-Host "[5/5] Signing local debug APK (apksigner)..."
    # F-18: Persist debug keystore outside build_fast/ (and outside repo) so adb install -r keeps signature stability
    $ksDir = Join-Path $env:LOCALAPPDATA "rotp-edge-build"
    New-Item -ItemType Directory -Force -Path $ksDir | Out-Null
    $keystore = if ($env:ROTP_DEBUG_KEYSTORE) { $env:ROTP_DEBUG_KEYSTORE } else { Join-Path $ksDir "local_debug.keystore" }
    if (!(Test-Path $keystore)) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $keytool -genkeypair -keystore $keystore -storepass android -keypass android `
            -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 3650 `
            -dname "CN=ROTP Edge Local Debug,O=ROTP,C=BR" 2>&1 | Out-Null
        $ErrorActionPreference = $prevEap
    }
    & $apksigner sign --ks $keystore --ks-pass pass:android --key-pass pass:android `
        --ks-key-alias androiddebugkey --out $outApk "$buildDir\aligned.apk"
    if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

    & $apksigner verify --verbose $outApk | Select-Object -First 4
    Get-Item $outApk | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
    Write-Host "[OK] APK compilado localmente em: $(Join-Path $projDir $outApk)"
} finally {
    Pop-Location
}
