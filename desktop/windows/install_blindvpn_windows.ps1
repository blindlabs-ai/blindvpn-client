# BlindVPN One-Click Windows 11/10 Installer, Auto-Updater & Offline Uninstaller
# Zero external dependencies (built-in PowerShell + SHA-256 verification + local Cargo source fallback).
# Usage: .\install_blindvpn_windows.ps1 [-NoElevate] [-NonInteractive] [-FromSource] [-Update] [-Uninstall]
param(
  [switch]$NoElevate,
  [switch]$NonInteractive,
  [switch]$FromSource,
  [switch]$Update,
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$OfflineUninstallScript = @'
# BlindVPN Clean Windows Uninstaller (100% offline, zero external dependencies)
$ErrorActionPreference = "SilentlyContinue"
Write-Host "Uninstalling BlindVPN..." -ForegroundColor Cyan
Get-Process -Name "blindvpn" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
schtasks.exe /Delete /F /TN "BlindVPN-AutoUpdate" 2>$null | Out-Null
schtasks.exe /Delete /F /TN "BlindVPN-L3-Helper" 2>$null | Out-Null
netsh advfirewall firewall delete rule name="BlindVPN-App" 2>$null | Out-Null
$StartMenuRoot = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$StartMenuDir = Join-Path $StartMenuRoot "BlindVPN"
if (Test-Path $StartMenuDir) { Remove-Item -Recurse -Force $StartMenuDir }
$StartMenuLnk = Join-Path $StartMenuRoot "BlindVPN.lnk"
if (Test-Path $StartMenuLnk) { Remove-Item -Force $StartMenuLnk }
$DesktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "BlindVPN.lnk"
if (Test-Path $DesktopLnk) { Remove-Item -Force $DesktopLnk }
Remove-Item -Recurse -Force "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BlindVPN" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BlindVPN" -ErrorAction SilentlyContinue
$Inet = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$ProxySrv = (Get-ItemProperty -Path $Inet -ErrorAction SilentlyContinue).ProxyServer
if ($ProxySrv -and $ProxySrv -like "*127.0.0.1:1080*") {
  Set-ItemProperty -Path $Inet -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
}
foreach ($Dir in @((Join-Path $env:LOCALAPPDATA "BlindVPN"), (Join-Path $env:ProgramFiles "BlindVPN"))) {
  if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue }
}
Write-Host "BlindVPN has been completely uninstalled." -ForegroundColor Green
'@

if ($Uninstall) {
  Invoke-Expression $OfflineUninstallScript
  exit 0
}
if ($Update) {
  foreach ($Cand in @(
    (Join-Path $env:ProgramFiles "BlindVPN\blindvpn.exe"),
    (Join-Path $env:LOCALAPPDATA "BlindVPN\blindvpn.exe")
  )) {
    if (Test-Path $Cand) {
      & $Cand update
      exit $LASTEXITCODE
    }
  }
}
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 3072
} catch {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
$IsAdmin = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# One-click self-elevation for interactive standard users so Wintun L3 + 10.66.0.1 DNS work out of the box.
if ((-not $IsAdmin) -and (-not $NoElevate) -and (-not $NonInteractive) -and [Environment]::UserInteractive) {
  $TempScript = $null
  try {
    $ExtraArgs = @()
    if ($FromSource) { $ExtraArgs += "-FromSource" }
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
      $Proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -PassThru -ArgumentList (@(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath
      ) + $ExtraArgs)
      if ($Proc -and $Proc.ExitCode -eq 0) { exit 0 }
    } elseif ($MyInvocation.MyCommand.ScriptContents) {
      $TempScript = Join-Path $env:TEMP ("blindvpn-elevate-" + [Guid]::NewGuid().ToString("N") + ".ps1")
      Set-Content -Path $TempScript -Value $MyInvocation.MyCommand.ScriptContents -Encoding ASCII
      $Proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -PassThru -ArgumentList (@(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $TempScript
      ) + $ExtraArgs)
      if ($Proc -and $Proc.ExitCode -eq 0) { exit 0 }
    }
  } catch {
    Write-Host "Administrator elevation declined or unavailable ($_); continuing with user-local install." -ForegroundColor Yellow
  } finally {
    if ($TempScript -and (Test-Path $TempScript)) {
      Remove-Item -Force -ErrorAction SilentlyContinue $TempScript
    }
  }
}

$PrimaryUrl = if ($env:BLINDVPN_DOWNLOAD_BASE) { $env:BLINDVPN_DOWNLOAD_BASE.TrimEnd("/") } else { "https://blindvpn.io/downloads" }
$SecondaryUrl = "https://blindvpn.lol/downloads"
$FallbackUrl = "https://github.com/blindlabs-ai/blindvpn-client/releases/latest/download"
$InstallDir = if ($IsAdmin) { Join-Path $env:ProgramFiles "BlindVPN" } else { Join-Path $env:LOCALAPPDATA "BlindVPN" }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$ExePath = Join-Path $InstallDir "blindvpn.exe"
$WintunPath = Join-Path $InstallDir "wintun.dll"
$IconPath = Join-Path $InstallDir "blindvpn.ico"
$SumsPath = Join-Path $InstallDir "SHA256SUMS.tmp"

function Get-BlindFile {
  param([string]$Uri, [string]$OutFile)
  $CurlExe = Join-Path $env:SystemRoot "System32\curl.exe"
  if (Test-Path $CurlExe) {
    & $CurlExe -fsSL --retry 2 --connect-timeout 10 --max-time 60 $Uri -o $OutFile
    if ($LASTEXITCODE -eq 0 -and (Test-Path $OutFile)) { return }
  }
  Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Uri $Uri -OutFile $OutFile
}

function Get-ExpectedSha256 {
  param([string]$SumsContent, [string]$ArtifactName)
  $Pattern = "(^|\s)\*?" + [regex]::Escape($ArtifactName) + "$"
  $Line = ($SumsContent -split "`r?`n" | Where-Object { $_ -match $Pattern } | Select-Object -First 1)
  if (-not $Line) { return "" }
  return ($Line.Trim() -split "\s+")[0].ToLower()
}

function Replace-BinaryAtomic {
  param([string]$TmpFile, [string]$DestPath)
  $OldFile = "$DestPath.old"
  if (Test-Path $OldFile) { Remove-Item -Force -ErrorAction SilentlyContinue $OldFile }
  if (Test-Path $DestPath) {
    try {
      Move-Item -Force -Path $DestPath -Destination $OldFile
    } catch {
      Get-Process -Name "blindvpn" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
      Start-Sleep -Milliseconds 300
      Move-Item -Force -Path $DestPath -Destination $OldFile
    }
  }
  Move-Item -Force -Path $TmpFile -Destination $DestPath
}

function Install-VerifiedFile {
  param(
    [string]$Uri,
    [string]$DestPath,
    [string]$ExpectedHash,
    [string]$Label
  )
  if ((-not $ExpectedHash) -or ($ExpectedHash -notmatch '^[0-9a-f]{64}$')) {
    throw "Missing or malformed SHA-256 entry for $Label in SHA256SUMS"
  }
  $TmpFile = "$DestPath.tmp"
  Remove-Item -Force -ErrorAction SilentlyContinue $TmpFile
  Get-BlindFile -Uri $Uri -OutFile $TmpFile
  $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $TmpFile).Hash.ToLower()
  if ($ActualHash -ne $ExpectedHash) {
    Remove-Item -Force -ErrorAction SilentlyContinue $TmpFile
    throw "SHA-256 verification failed for $Label! Expected '$ExpectedHash' got '$ActualHash'"
  }
  Write-Host "SHA-256 verified ($Label): $ActualHash" -ForegroundColor Green
  Replace-BinaryAtomic -TmpFile $TmpFile -DestPath $DestPath
}

$ActiveBase = ""
$SumsText = ""
$InstalledExe = $false

if (-not $FromSource) {
  $Mirrors = @($PrimaryUrl)
  if ($PrimaryUrl -ne $SecondaryUrl) { $Mirrors += $SecondaryUrl }
  if ($PrimaryUrl -ne $FallbackUrl) { $Mirrors += $FallbackUrl }
  foreach ($Mirror in $Mirrors) {
    try {
      Write-Host "Checking BlindVPN release at $Mirror..." -ForegroundColor Cyan
      Get-BlindFile -Uri "$Mirror/SHA256SUMS" -OutFile $SumsPath
      $CandidateSums = Get-Content -Raw -Encoding UTF8 -Path $SumsPath
      Remove-Item -Force -ErrorAction SilentlyContinue $SumsPath
      $ExpectedExe = Get-ExpectedSha256 -SumsContent $CandidateSums -ArtifactName "blindvpn-windows-x86_64.exe"
      if ($ExpectedExe) {
        Install-VerifiedFile -Uri "$Mirror/blindvpn-windows-x86_64.exe" -DestPath $ExePath -ExpectedHash $ExpectedExe -Label "blindvpn-windows-x86_64.exe"
        $ActiveBase = $Mirror
        $SumsText = $CandidateSums
        $InstalledExe = $true
        break
      }
    } catch {
      Remove-Item -Force -ErrorAction SilentlyContinue $SumsPath
      Write-Host "Mirror $Mirror unavailable ($_); trying next..." -ForegroundColor Yellow
    }
  }
}

if (-not $InstalledExe) {
  if ((Test-Path ".\Cargo.toml") -and ((Get-Content -Raw ".\Cargo.toml") -match 'name = "blindvpn"')) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
      throw "Rust toolchain (cargo) is required to build BlindVPN from local source."
    }
    Write-Host "Building zero-dependency BlindVPN from local source..." -ForegroundColor Cyan
    & cargo build --release --offline --bin blindvpn
    if ($LASTEXITCODE -ne 0) {
      & cargo build --release --bin blindvpn
      if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    }
    $TmpBuilt = "$ExePath.tmp"
    Copy-Item -Force ".\target\release\blindvpn.exe" $TmpBuilt
    Replace-BinaryAtomic -TmpFile $TmpBuilt -DestPath $ExePath
    $InstalledExe = $true
  } else {
    throw "Could not download blindvpn-windows-x86_64.exe from $PrimaryUrl or $FallbackUrl. Clone https://github.com/blindlabs-ai/blindvpn-client and run .\desktop\windows\install_blindvpn_windows.ps1 -FromSource."
  }
}

& $ExePath selftest
if ($LASTEXITCODE -ne 0) { throw "blindvpn selftest failed with exit code $LASTEXITCODE" }

$WintunStaged = $false
if ($ActiveBase -and $SumsText) {
  $ExpectedWintun = Get-ExpectedSha256 -SumsContent $SumsText -ArtifactName "wintun.dll"
  if ($ExpectedWintun) {
    Write-Host "Downloading and verifying WHQL-signed Wintun driver (wintun.dll)..." -ForegroundColor Cyan
    Install-VerifiedFile -Uri "$ActiveBase/wintun.dll" -DestPath $WintunPath -ExpectedHash $ExpectedWintun -Label "wintun.dll"
    $WintunStaged = $true
  }
}
if ((-not $WintunStaged) -and (Test-Path ".\desktop\windows\wintun.dll")) {
  Copy-Item -Force ".\desktop\windows\wintun.dll" $WintunPath
  $WintunStaged = $true
} elseif (Test-Path $WintunPath) {
  $WintunStaged = $true
}

if (Test-Path ".\desktop\assets\blindvpn.ico") {
  Copy-Item -Force ".\desktop\assets\blindvpn.ico" $IconPath
} elseif ($ActiveBase) {
  try { Get-BlindFile -Uri "$ActiveBase/blindvpn.ico" -OutFile $IconPath } catch {}
}

$HelperReady = $false
if ($IsAdmin) {
  try {
    & netsh advfirewall firewall delete rule name="BlindVPN-App" | Out-Null
    & netsh advfirewall firewall add rule name="BlindVPN-App" dir=out action=allow program="$ExePath" enable=yes profile=any | Out-Null
    Write-Host "Windows Defender Firewall rule pre-registered for $ExePath." -ForegroundColor Green
  } catch {
    Write-Host "Firewall pre-registration skipped: $_" -ForegroundColor Yellow
  }
  try {
    $TaskCmd = "`"$ExePath`" desktop"
    & schtasks.exe /Create /TN "BlindVPN-L3-Helper" /TR $TaskCmd /SC ONLOGON /RL HIGHEST /F | Out-Null
    if ($LASTEXITCODE -eq 0) {
      $HelperReady = $true
      Write-Host "Registered elevated launch helper task: BlindVPN-L3-Helper." -ForegroundColor Green
    }
  } catch {
    Write-Host "Scheduled helper task registration skipped: $_" -ForegroundColor Yellow
  }
}

try {
  $WshShell = New-Object -ComObject WScript.Shell
  $Targets = @([Environment]::GetFolderPath("Desktop"), (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"))
  foreach ($Dir in $Targets) {
    if ($Dir -and (Test-Path $Dir)) {
      $Lnk = $WshShell.CreateShortcut((Join-Path $Dir "BlindVPN.lnk"))
      $Lnk.TargetPath = $ExePath
      $Lnk.Arguments = "desktop"
      $Lnk.WorkingDirectory = $InstallDir
      $Lnk.WindowStyle = 1
      $Lnk.Description = "BlindVPN Client"
      if ((Test-Path $IconPath) -and ((Get-Item $IconPath).Length -gt 0)) {
        $Lnk.IconLocation = "$IconPath,0"
      }
      $Lnk.Save()
    }
  }
} catch {
  Write-Host "Shortcut creation skipped: $_" -ForegroundColor Yellow
}

try {
  $AutoUpdCmd = "`"$ExePath`" update"
  & schtasks.exe /Create /TN "BlindVPN-AutoUpdate" /TR $AutoUpdCmd /SC DAILY /ST 04:00 /F 2>$null | Out-Null
} catch {}

try {
  $UninstPs1 = Join-Path $InstallDir "uninstall_blindvpn_windows.ps1"
  Set-Content -Path $UninstPs1 -Value $OfflineUninstallScript -Encoding ASCII
  $RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BlindVPN"
  New-Item -Path $RegPath -Force | Out-Null
  Set-ItemProperty -Path $RegPath -Name "DisplayName" -Value "BlindVPN"
  Set-ItemProperty -Path $RegPath -Name "Publisher" -Value "Blind Labs"
  Set-ItemProperty -Path $RegPath -Name "DisplayVersion" -Value "0.2.0"
  Set-ItemProperty -Path $RegPath -Name "InstallLocation" -Value $InstallDir
  Set-ItemProperty -Path $RegPath -Name "DisplayIcon" -Value "$IconPath,0"
  Set-ItemProperty -Path $RegPath -Name "UninstallString" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$UninstPs1`""
  Set-ItemProperty -Path $RegPath -Name "NoModify" -Type DWord -Value 1
  Set-ItemProperty -Path $RegPath -Name "NoRepair" -Type DWord -Value 1
} catch {}

if ($WintunStaged -and $IsAdmin) {
  Write-Host "L3 Wintun Ready ($InstallDir; dual-stack IPv4+IPv6 L3 TUN + 10.66.0.1 DNS; daily auto-updates enabled; helper=$HelperReady; kill-switch Off by default)." -ForegroundColor Green
} else {
  Write-Host "Degraded: SOCKS5 only (re-run elevated for L3 + DNS acceleration)" -ForegroundColor Yellow
}

if (-not $NonInteractive) {
  Start-Process -FilePath $ExePath -ArgumentList "desktop"
}
