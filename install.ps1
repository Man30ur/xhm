<#
.SYNOPSIS
    XHM Windows Installer (PowerShell)
.DESCRIPTION
    Installs XHM to %LOCALAPPDATA%\xhm with Xray-core, sing-box, wintun.dll,
    CLI wrappers (xhm / xhm-gui), Start Menu & Desktop shortcuts.
    Supports one-line remote execution:
      irm https://raw.githubusercontent.com/Man30ur/xhm/main/install.ps1 | iex
#>
param(
    [switch]$NoDeps,
    [switch]$NoShortcuts,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "xhm")
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoOwner = "Man30ur"
$RepoName = "xhm"
$Branch = "main"

function Write-Step([string]$Msg) {
    Write-Host "==> $Msg" -ForegroundColor Cyan
}

function Find-Python {
    foreach ($cand in @("python", "python3")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if ($cmd) {
            try {
                $ver = & $cmd.Source -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}'); sys.exit(0 if sys.version_info >= (3,8) else 1)" 2>$null
                if ($LASTEXITCODE -eq 0) {
                    $pyDir = Split-Path -Parent $cmd.Source
                    $pyw = Join-Path $pyDir "pythonw.exe"
                    return @{
                        Python = $cmd.Source
                        PythonW = if (Test-Path $pyw) { $pyw } else { $cmd.Source }
                        Version = $ver
                    }
                }
            } catch {}
        }
    }
    $pyLauncher = Get-Command "py" -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        try {
            $exe = & $pyLauncher.Source -3 -c "import sys; print(sys.executable); sys.exit(0 if sys.version_info >= (3,8) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $exe -and (Test-Path $exe)) {
                $pyw = Join-Path (Split-Path -Parent $exe) "pythonw.exe"
                return @{
                    Python = $exe
                    PythonW = if (Test-Path $pyw) { $pyw } else { $exe }
                    Version = "3.x"
                }
            }
        } catch {}
    }
    return $null
}

$PyInfo = Find-Python
if (-not $PyInfo) {
    Write-Host "[!] Python 3.8+ is required for source installation." -ForegroundColor Red
    Write-Host "    Install Python automatically with:  winget install Python.Python.3.12" -ForegroundColor Yellow
    Write-Host "    OR download the zero-install Portable ZIP from:" -ForegroundColor Yellow
    Write-Host "    https://github.com/$RepoOwner/$RepoName/releases/latest" -ForegroundColor Green
    exit 1
}
Write-Host "[OK] Found Python ($($PyInfo.Version)): $($PyInfo.Python)" -ForegroundColor Green

# Resolve source directory (local checkout or remote zip bootstrap)
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { "" }
$CleanupTemp = $null
$SourceDir = $ScriptDir

if (-not $SourceDir -or -not (Test-Path (Join-Path $SourceDir "lib\xhm_core.py"))) {
    Write-Step "Downloading latest XHM source archive..."
    $CleanupTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("xhm_install_" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $CleanupTemp -Force | Out-Null
    $ZipPath = Join-Path $CleanupTemp "xhm.zip"
    $ExtractDir = Join-Path $CleanupTemp "src"
    Invoke-WebRequest -Uri "https://github.com/$RepoOwner/$RepoName/archive/refs/heads/$Branch.zip" -OutFile $ZipPath -UseBasicParsing
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
    $Sub = Get-ChildItem -Path $ExtractDir -Directory | Select-Object -First 1
    if (-not $Sub) { throw "Failed to extract XHM archive." }
    $SourceDir = $Sub.FullName
}

try {
    $BinDir = Join-Path $InstallDir "bin"
    $LibDir = Join-Path $InstallDir "lib"
    $WebDir = Join-Path $InstallDir "web"
    New-Item -ItemType Directory -Path $InstallDir, $BinDir, $LibDir, $WebDir -Force | Out-Null

    Write-Step "Copying XHM core, web UI, and scripts to $InstallDir..."
    Copy-Item -Path (Join-Path $SourceDir "lib\*") -Destination $LibDir -Recurse -Force
    Copy-Item -Path (Join-Path $SourceDir "web\*") -Destination $WebDir -Recurse -Force
    Copy-Item -Path (Join-Path $SourceDir "bin\*") -Destination $BinDir -Recurse -Force
    if (Test-Path (Join-Path $SourceDir "VERSION")) {
        Copy-Item -Path (Join-Path $SourceDir "VERSION") -Destination (Join-Path $InstallDir "VERSION") -Force
    }

    if (-not $NoDeps) {
        $TmpDeps = Join-Path ([System.IO.Path]::GetTempPath()) ("xhm_deps_" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $TmpDeps -Force | Out-Null
        $Headers = @{ "User-Agent" = "xhm-windows-installer" }

        try {
            Write-Step "Downloading Xray-core (Windows x64)..."
            $xrayRel = Invoke-RestMethod -Uri "https://api.github.com/repos/XTLS/Xray-core/releases/latest" -Headers $Headers
            $xrayAsset = $xrayRel.assets | Where-Object { $_.name -eq "Xray-windows-64.zip" } | Select-Object -First 1
            if ($xrayAsset) {
                $xrayZip = Join-Path $TmpDeps "xray.zip"
                $xrayOut = Join-Path $TmpDeps "xray"
                Invoke-WebRequest -Uri $xrayAsset.browser_download_url -OutFile $xrayZip -UseBasicParsing
                Expand-Archive -Path $xrayZip -DestinationPath $xrayOut -Force
                foreach ($f in @("xray.exe", "geoip.dat", "geosite.dat")) {
                    $srcF = Get-ChildItem -Path $xrayOut -Filter $f -Recurse | Select-Object -First 1
                    if ($srcF) { Copy-Item $srcF.FullName (Join-Path $BinDir $f) -Force }
                }
                Write-Host "[OK] Installed Xray-core $($xrayRel.tag_name)" -ForegroundColor Green
            }
        } catch {
            Write-Host "[!] Xray-core download warning: $_" -ForegroundColor Yellow
        }

        try {
            Write-Step "Downloading sing-box (Windows amd64)..."
            $sbRel = Invoke-RestMethod -Uri "https://api.github.com/repos/SagerNet/sing-box/releases/latest" -Headers $Headers
            $sbAsset = $sbRel.assets | Where-Object { $_.name -match "sing-box-.*-windows-amd64\.zip$" } | Select-Object -First 1
            if ($sbAsset) {
                $sbZip = Join-Path $TmpDeps "singbox.zip"
                $sbOut = Join-Path $TmpDeps "singbox"
                Invoke-WebRequest -Uri $sbAsset.browser_download_url -OutFile $sbZip -UseBasicParsing
                Expand-Archive -Path $sbZip -DestinationPath $sbOut -Force
                $sbExe = Get-ChildItem -Path $sbOut -Filter "sing-box.exe" -Recurse | Select-Object -First 1
                if ($sbExe) {
                    Copy-Item $sbExe.FullName (Join-Path $BinDir "sing-box.exe") -Force
                    Write-Host "[OK] Installed sing-box $($sbRel.tag_name)" -ForegroundColor Green
                }
            }
        } catch {
            Write-Host "[!] sing-box download warning: $_" -ForegroundColor Yellow
        }

        try {
            Write-Step "Downloading Wintun driver (for TUN Mode)..."
            $wtZip = Join-Path $TmpDeps "wintun.zip"
            $wtOut = Join-Path $TmpDeps "wintun"
            Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $wtZip -UseBasicParsing
            Expand-Archive -Path $wtZip -DestinationPath $wtOut -Force
            $wtDll = Get-ChildItem -Path $wtOut -Filter "wintun.dll" -Recurse | Where-Object { $_.DirectoryName -match "amd64" } | Select-Object -First 1
            if ($wtDll) {
                Copy-Item $wtDll.FullName (Join-Path $BinDir "wintun.dll") -Force
                Write-Host "[OK] Installed wintun.dll" -ForegroundColor Green
            }
        } catch {
            Write-Host "[!] Wintun download warning: $_" -ForegroundColor Yellow
        }

        Remove-Item -Path $TmpDeps -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Generate Windows launchers
    $PyExe = $PyInfo.Python
    $PyWExe = $PyInfo.PythonW

    @"
@echo off
setlocal
"$PyExe" "%~dp0xhm" %*
"@ | Set-Content -Path (Join-Path $BinDir "xhm.cmd") -Encoding ASCII

    @"
@echo off
setlocal
"$PyExe" "%~dp0xhm-gui.py" %*
"@ | Set-Content -Path (Join-Path $BinDir "xhm-gui.cmd") -Encoding ASCII

    @"
Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
binDir = fso.GetParentFolderName(WScript.ScriptFullName)
WshShell.Run """$PyWExe"" """ & binDir & "\xhm-gui.py""", 0, False
"@ | Set-Content -Path (Join-Path $BinDir "Start-XHM.vbs") -Encoding ASCII

    # Add BinDir to User PATH cleanly
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($userPath) { $parts = $userPath -split ";" | Where-Object { $_ -ne "" } }
    if ($parts -notcontains $BinDir) {
        $newPath = ($parts + $BinDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$BinDir"
        Write-Host "[OK] Added $BinDir to User PATH" -ForegroundColor Green
    }

    # Write install_meta.json for XHM Update Checker
    $versionVal = "1.1.0"
    if (Test-Path (Join-Path $InstallDir "VERSION")) {
        $versionVal = (Get-Content (Join-Path $InstallDir "VERSION") -Raw).Trim()
    }
    $commitSha = ""
    $shortCommit = ""
    $repoDirVal = ""
    if (Test-Path (Join-Path $SourceDir ".git")) {
        $repoDirVal = $SourceDir
        try {
            $commitSha = (git -C $SourceDir rev-parse HEAD 2>$null).Trim()
            $shortCommit = (git -C $SourceDir rev-parse --short HEAD 2>$null).Trim()
        } catch {}
    }
    $metaObj = [ordered]@{
        version = $versionVal
        commit = $commitSha
        short_commit = $shortCommit
        branch = $Branch
        remote_url = "https://github.com/$RepoOwner/$RepoName.git"
        repo_dir = $repoDirVal
        installed_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        bootstrap_mode = ($repoDirVal -eq "")
    }
    $metaObj | ConvertTo-Json | Set-Content -Path (Join-Path $InstallDir "install_meta.json") -Encoding UTF8

    if (-not $NoShortcuts) {
        try {
            $WshShell = New-Object -ComObject WScript.Shell
            $ico = Join-Path $WebDir "favicon.ico"
            $vbsTarget = Join-Path $BinDir "Start-XHM.vbs"

            $startMenu = Join-Path ([Environment]::GetFolderPath("Programs")) "XHM.lnk"
            $sc1 = $WshShell.CreateShortcut($startMenu)
            $sc1.TargetPath = "wscript.exe"
            $sc1.Arguments = "`"$vbsTarget`""
            $sc1.WorkingDirectory = $InstallDir
            if (Test-Path $ico) { $sc1.IconLocation = $ico }
            $sc1.Save()

            $desktop = Join-Path ([Environment]::GetFolderPath("Desktop")) "XHM.lnk"
            $sc2 = $WshShell.CreateShortcut($desktop)
            $sc2.TargetPath = "wscript.exe"
            $sc2.Arguments = "`"$vbsTarget`""
            $sc2.WorkingDirectory = $InstallDir
            if (Test-Path $ico) { $sc2.IconLocation = $ico }
            $sc2.Save()
            Write-Host "[OK] Created Desktop and Start Menu shortcuts" -ForegroundColor Green
        } catch {
            Write-Host "[!] Shortcut creation warning: $_" -ForegroundColor Yellow
        }
    }

    Write-Host ""
    Write-Host "XHM $versionVal installed successfully on Windows!" -ForegroundColor Green
    Write-Host "  - Double-click 'XHM' on your Desktop or run 'xhm-gui' in PowerShell." -ForegroundColor White
    Write-Host "  - For TUN Mode, right-click 'XHM' -> Run as administrator (or launch elevated PowerShell)." -ForegroundColor Gray
} finally {
    if ($CleanupTemp -and (Test-Path $CleanupTemp)) {
        Remove-Item -Path $CleanupTemp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
