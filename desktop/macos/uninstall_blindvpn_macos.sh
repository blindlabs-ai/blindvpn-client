#!/bin/sh
# BlindVPN Clean macOS Uninstaller (Apple Silicon arm64 & Intel x86_64)
# Pure POSIX /bin/sh (compatible with macOS /bin/sh, /bin/bash 3.2.57, zsh, and dash).
# Works 100% offline with zero external dependencies.
set -eu

has_tty() {
  ( : </dev/tty ) 2>/dev/null
}

echo "Uninstalling BlindVPN..."
pkill -x BlindVPN >/dev/null 2>&1 || true
pkill -x blindvpn-bin >/dev/null 2>&1 || true
pkill -x blindvpn-arm64 >/dev/null 2>&1 || true
pkill -x blindvpn-x86_64 >/dev/null 2>&1 || true
pkill -x blindvpn >/dev/null 2>&1 || true

LA_PLIST="${HOME}/Library/LaunchAgents/ai.blindlabs.blindvpn.updater.plist"
if [ -f "$LA_PLIST" ]; then
  if command -v launchctl >/dev/null 2>&1; then
    launchctl unload "$LA_PLIST" >/dev/null 2>&1 || true
  fi
  rm -f "$LA_PLIST"
fi

rm -rf "/Applications/BlindVPN.app" "${HOME}/Applications/BlindVPN.app" 2>/dev/null || true
rm -f "${HOME}/.local/bin/blindvpn" "${HOME}/.local/bin/blindvpn-uninstall"

PRIV_SUPPORT_DIR="/Library/Application Support/BlindVPN"
if [ -e "$PRIV_SUPPORT_DIR" ] || [ -e /etc/sudoers.d/blindvpn-l3 ] || [ -e /usr/local/bin/blindvpn ]; then
  if [ "$(id -u)" -eq 0 ]; then
    rm -rf "$PRIV_SUPPORT_DIR"
    rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn
  elif command -v sudo >/dev/null 2>&1; then
    echo "Removing privileged utun helper (${PRIV_SUPPORT_DIR} & sudoers rule)..."
    if sudo -n true 2>/dev/null; then
      sudo rm -rf "$PRIV_SUPPORT_DIR" 2>/dev/null || true
      sudo rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn 2>/dev/null || true
    elif has_tty; then
      { sudo rm -rf "$PRIV_SUPPORT_DIR" && sudo rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn; } </dev/tty 2>/dev/null || true
    fi
  fi
fi

echo "BlindVPN has been completely uninstalled."
