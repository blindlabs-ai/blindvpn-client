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

foreach ($Dir in @(
  (Join-Path $env:LOCALAPPDATA "BlindVPN"),
  (Join-Path $env:ProgramFiles "BlindVPN")
)) {
  if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir -ErrorAction SilentlyContinue }
}

Write-Host "BlindVPN has been completely uninstalled." -ForegroundColor Green
