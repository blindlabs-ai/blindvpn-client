# BlindVPN One-Click Windows 11/10 Installer (1-Click UAC Elevation / Verified SHA-256 / Wintun L3 TUN + DNS)
# Usage: .\install_blindvpn_windows.ps1 [-NoElevate] [-NonInteractive]
param(
  [switch]$NoElevate,
  [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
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
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
      $Proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -PassThru -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath
      )
      if ($Proc -and $Proc.ExitCode -eq 0) { exit 0 }
    } elseif ($MyInvocation.MyCommand.ScriptContents) {
      $TempScript = Join-Path $env:TEMP ("blindvpn-elevate-" + [Guid]::NewGuid().ToString("N") + ".ps1")
      Set-Content -Path $TempScript -Value $MyInvocation.MyCommand.ScriptContents -Encoding ASCII
      $Proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -PassThru -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $TempScript
      )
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

$BaseUrl = if ($env:BLINDVPN_DOWNLOAD_BASE) { $env:BLINDVPN_DOWNLOAD_BASE.TrimEnd("/") } else { "https://blindvpn.lol/downloads" }
$InstallDir = if ($IsAdmin) { Join-Path $env:ProgramFiles "BlindVPN" } else { Join-Path $env:LOCALAPPDATA "BlindVPN" }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$ExePath = Join-Path $InstallDir "blindvpn.exe"
$WintunPath = Join-Path $InstallDir "wintun.dll"
$IconPath = Join-Path $InstallDir "blindvpn.ico"
$SumsPath = Join-Path $InstallDir "SHA256SUMS.tmp"
$SumsUrl = "$BaseUrl/SHA256SUMS"
$ExeUrl  = "$BaseUrl/blindvpn-windows-x86_64.exe"
$WintunUrl = "$BaseUrl/wintun.dll"
$IconUrl = "$BaseUrl/blindvpn.ico"

function Get-BlindFile {
  param([string]$Uri, [string]$OutFile)
  $CurlExe = Join-Path $env:SystemRoot "System32\curl.exe"
  if (Test-Path $CurlExe) {
    & $CurlExe -fsSL --retry 2 --connect-timeout 15 $Uri -o $OutFile
    if ($LASTEXITCODE -eq 0 -and (Test-Path $OutFile)) { return }
  }
  Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile
}

function Get-ExpectedSha256 {
  param([string]$SumsContent, [string]$ArtifactName)
  $Pattern = "(^|\s)\*?" + [regex]::Escape($ArtifactName) + "$"
  $Line = ($SumsContent -split "`r?`n" | Where-Object { $_ -match $Pattern } | Select-Object -First 1)
  if (-not $Line) { return "" }
  return ($Line.Trim() -split "\s+")[0].ToLower()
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
  $OldFile = "$DestPath.old"
  Remove-Item -Force -ErrorAction SilentlyContinue $TmpFile
  Get-BlindFile -Uri $Uri -OutFile $TmpFile
  $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $TmpFile).Hash.ToLower()
  if ($ActualHash -ne $ExpectedHash) {
    Remove-Item -Force -ErrorAction SilentlyContinue $TmpFile
    throw "SHA-256 verification failed for $Label! Expected '$ExpectedHash' got '$ActualHash'"
  }
  Write-Host "SHA-256 verified ($Label): $ActualHash" -ForegroundColor Green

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

Write-Host "Downloading BlindVPN for Windows (x86_64) into $InstallDir..." -ForegroundColor Cyan
Get-BlindFile -Uri $SumsUrl -OutFile $SumsPath
$SumsText = Get-Content -Raw -Encoding UTF8 -Path $SumsPath
Remove-Item -Force -ErrorAction SilentlyContinue $SumsPath

$ExpectedExe = Get-ExpectedSha256 -SumsContent $SumsText -ArtifactName "blindvpn-windows-x86_64.exe"
Install-VerifiedFile -Uri $ExeUrl -DestPath $ExePath -ExpectedHash $ExpectedExe -Label "blindvpn-windows-x86_64.exe"

$ExpectedWintun = Get-ExpectedSha256 -SumsContent $SumsText -ArtifactName "wintun.dll"
$WintunStaged = $false
if ($ExpectedWintun) {
  Write-Host "Downloading and verifying WHQL-signed Wintun driver (wintun.dll)..." -ForegroundColor Cyan
  Install-VerifiedFile -Uri $WintunUrl -DestPath $WintunPath -ExpectedHash $ExpectedWintun -Label "wintun.dll"
  $WintunStaged = $true
} elseif (Test-Path $WintunPath) {
  $WintunStaged = $true
}

# Download multi-resolution BlindVPN icon (.ico) for Desktop & Start Menu shortcuts
try {
  Get-BlindFile -Uri $IconUrl -OutFile $IconPath
} catch {
  Write-Host "Icon download skipped: $_" -ForegroundColor Yellow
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

# Create Start Menu & Desktop shortcuts launching clean BlindVPN Desktop UI with icon
try {
  $WshShell = New-Object -ComObject WScript.Shell
  $Targets = @([Environment]::GetFolderPath("Desktop"), (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"))
  foreach ($Dir in $Targets) {
    if ($Dir -and (Test-Path $Dir)) {
      $Lnk = $WshShell.CreateShortcut((Join-Path $Dir "BlindVPN.lnk"))
      $Lnk.TargetPath = $ExePath
      $Lnk.Arguments = "desktop"
      $Lnk.WorkingDirectory = $InstallDir
      $Lnk.WindowStyle = 7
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

if ($WintunStaged -and $IsAdmin) {
  Write-Host "L3 Wintun Ready ($InstallDir; dual-stack IPv4+IPv6 L3 TUN + 10.66.0.1 DNS; helper=$HelperReady; kill-switch Off by default)." -ForegroundColor Green
} else {
  Write-Host "Degraded: SOCKS5 only (re-run elevated for L3 + DNS acceleration)" -ForegroundColor Yellow
}

if (-not $NonInteractive) {
  Start-Process -FilePath $ExePath -ArgumentList "desktop" -WindowStyle Minimized
}
