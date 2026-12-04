<#
.SYNOPSIS
    Builds a self-contained Windows x64 Portable ZIP for XHM (zero Python install required).
.DESCRIPTION
    Downloads Python 3.12 Embeddable x64, Xray-core Windows x64, sing-box Windows amd64,
    and wintun.dll, then packages them with XHM into dist/XHM-Windows-x64-Portable.zip.
#>
param(
    [string]$OutDir = "dist",
    [string]$PythonVersion = "3.12.8",
    [string]$WintunVersion = "0.14.1"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$DistRoot = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $RepoRoot $OutDir }
$PkgName = "XHM-Windows-x64-Portable"
$StageDir = Join-Path $DistRoot $PkgName
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xhm_portable_" + [Guid]::NewGuid().ToString("N"))

if (Test-Path $StageDir) { Remove-Item -Path $StageDir -Recurse -Force }
New-Item -ItemType Directory -Path $StageDir, $TmpDir -Force | Out-Null

$Headers = @{ "User-Agent" = "xhm-release-builder" }

try {
    Write-Host "==> Copying XHM source assets..." -ForegroundColor Cyan
    $BinDir = Join-Path $StageDir "bin"
    $LibDir = Join-Path $StageDir "lib"
    $WebDir = Join-Path $StageDir "web"
    $PyDir = Join-Path $StageDir "python"
    New-Item -ItemType Directory -Path $BinDir, $LibDir, $WebDir, $PyDir -Force | Out-Null

    Copy-Item -Path (Join-Path $RepoRoot "lib\*") -Destination $LibDir -Recurse -Force
    Copy-Item -Path (Join-Path $RepoRoot "web\*") -Destination $WebDir -Recurse -Force
    Copy-Item -Path (Join-Path $RepoRoot "bin\xhm") -Destination (Join-Path $BinDir "xhm") -Force
    Copy-Item -Path (Join-Path $RepoRoot "bin\xhm-gui.py") -Destination (Join-Path $BinDir "xhm-gui.py") -Force
    if (Test-Path (Join-Path $RepoRoot "VERSION")) {
        Copy-Item -Path (Join-Path $RepoRoot "VERSION") -Destination (Join-Path $StageDir "VERSION") -Force
    }

    Write-Host "==> Downloading Python $PythonVersion Embeddable (amd64)..." -ForegroundColor Cyan
    $PyZip = Join-Path $TmpDir "python-embed.zip"
    Invoke-WebRequest -Uri "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip" -OutFile $PyZip -UseBasicParsing
    Expand-Archive -Path $PyZip -DestinationPath $PyDir -Force

    # Configure ._pth so embedded Python finds sibling ../lib automatically
    $PthFile = Get-ChildItem -Path $PyDir -Filter "*._pth" | Select-Object -First 1
    if ($PthFile) {
        Add-Content -Path $PthFile.FullName -Value "`n..\lib"
    }

    Write-Host "==> Downloading Xray-core Windows x64..." -ForegroundColor Cyan
    $xrayRel = Invoke-RestMethod -Uri "https://api.github.com/repos/XTLS/Xray-core/releases/latest" -Headers $Headers
    $xrayAsset = $xrayRel.assets | Where-Object { $_.name -eq "Xray-windows-64.zip" } | Select-Object -First 1
    if (-not $xrayAsset) { throw "Could not find Xray-windows-64.zip asset." }
    $xrayZip = Join-Path $TmpDir "xray.zip"
    $xrayOut = Join-Path $TmpDir "xray"
    Invoke-WebRequest -Uri $xrayAsset.browser_download_url -OutFile $xrayZip -UseBasicParsing
    Expand-Archive -Path $xrayZip -DestinationPath $xrayOut -Force
    foreach ($f in @("xray.exe", "geoip.dat", "geosite.dat")) {
        $src = Get-ChildItem -Path $xrayOut -Filter $f -Recurse | Select-Object -First 1
        if ($src) { Copy-Item $src.FullName (Join-Path $BinDir $f) -Force }
    }

    Write-Host "==> Downloading sing-box Windows amd64..." -ForegroundColor Cyan
    $sbRel = Invoke-RestMethod -Uri "https://api.github.com/repos/SagerNet/sing-box/releases/latest" -Headers $Headers
    $sbAsset = $sbRel.assets | Where-Object { $_.name -match "sing-box-.*-windows-amd64\.zip$" } | Select-Object -First 1
    if (-not $sbAsset) { throw "Could not find sing-box windows-amd64.zip asset." }
    $sbZip = Join-Path $TmpDir "singbox.zip"
    $sbOut = Join-Path $TmpDir "singbox"
    Invoke-WebRequest -Uri $sbAsset.browser_download_url -OutFile $sbZip -UseBasicParsing
    Expand-Archive -Path $sbZip -DestinationPath $sbOut -Force
    $sbExe = Get-ChildItem -Path $sbOut -Filter "sing-box.exe" -Recurse | Select-Object -First 1
    if (-not $sbExe) { throw "sing-box.exe not found inside archive." }
    Copy-Item $sbExe.FullName (Join-Path $BinDir "sing-box.exe") -Force

    Write-Host "==> Downloading Wintun $WintunVersion..." -ForegroundColor Cyan
    $wtZip = Join-Path $TmpDir "wintun.zip"
    $wtOut = Join-Path $TmpDir "wintun"
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-$WintunVersion.zip" -OutFile $wtZip -UseBasicParsing
    Expand-Archive -Path $wtZip -DestinationPath $wtOut -Force
    $wtDll = Get-ChildItem -Path $wtOut -Filter "wintun.dll" -Recurse | Where-Object { $_.DirectoryName -match "amd64" } | Select-Object -First 1
    if (-not $wtDll) { throw "wintun.dll (amd64) not found inside archive." }
    Copy-Item $wtDll.FullName (Join-Path $BinDir "wintun.dll") -Force

    # Launchers at archive root
    @"
Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
rootDir = fso.GetParentFolderName(WScript.ScriptFullName)
WshShell.Run """" & rootDir & "\python\pythonw.exe"" """ & rootDir & "\bin\xhm-gui.py""", 0, False
"@ | Set-Content -Path (Join-Path $StageDir "Start-XHM.vbs") -Encoding ASCII

    @"
@echo off
setlocal
"%~dp0python\python.exe" "%~dp0bin\xhm-gui.py" %*
"@ | Set-Content -Path (Join-Path $StageDir "Start-XHM.cmd") -Encoding ASCII

    @"
@echo off
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
wscript.exe "%~dp0Start-XHM.vbs"
"@ | Set-Content -Path (Join-Path $StageDir "Run-as-Admin-for-TUN.cmd") -Encoding ASCII

    @"
@echo off
setlocal
"%~dp0python\python.exe" "%~dp0bin\xhm" %*
"@ | Set-Content -Path (Join-Path $StageDir "xhm.cmd") -Encoding ASCII

    @"
XHM Portable for Windows x64
============================

1. Normal Launch (System Proxy + Proxy Chain + All Protocols):
   Double-click "Start-XHM.vbs" (no console window).

2. Full System TUN Mode (wintun.dll):
   Double-click "Run-as-Admin-for-TUN.cmd" and accept UAC prompt,
   then toggle TUN Mode in the sidebar.

3. Command Line:
   Run ".\xhm.cmd status", ".\xhm.cmd list", ".\xhm.cmd on <server>", etc.

User configs and traffic history are saved in:
%LOCALAPPDATA%\xhm
"@ | Set-Content -Path (Join-Path $StageDir "README-Windows.txt") -Encoding UTF8

    $ZipOut = Join-Path $DistRoot "$PkgName.zip"
    if (Test-Path $ZipOut) { Remove-Item -Path $ZipOut -Force }
    Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipOut -CompressionLevel Optimal
    Write-Host "[OK] Built Windows Portable ZIP: $ZipOut" -ForegroundColor Green
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
