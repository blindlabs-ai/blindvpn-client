#!/bin/sh
# BlindVPN Clean Linux Uninstaller (x86_64 & ARM64)
# Pure POSIX /bin/sh. Works 100% offline with zero external dependencies.
set -eu

echo "Uninstalling BlindVPN..."
pkill -x blindvpn >/dev/null 2>&1 || true

if command -v systemctl >/dev/null 2>&1; then
  systemctl --user disable --now blindvpn-update.timer >/dev/null 2>&1 || true
  rm -f "${HOME}/.config/systemd/user/blindvpn-update.timer" "${HOME}/.config/systemd/user/blindvpn-update.service"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

rm -f \
  "${HOME}/.local/bin/blindvpn" \
  "${HOME}/.local/bin/blindvpn-uninstall" \
  "${HOME}/.local/share/applications/blindvpn.desktop" \
  "${HOME}/.local/share/applications/blindvpn-uninstall.desktop" \
  "${HOME}/.local/share/icons/hicolor/scalable/apps/blindvpn.svg" \
  "${HOME}/.local/share/icons/hicolor/256x256/apps/blindvpn.png" \
  "${HOME}/.local/share/pixmaps/blindvpn.png"

if [ -e /usr/local/bin/blindvpn ] || [ -e /etc/sudoers.d/blindvpn-l3 ]; then
  if [ "$(id -u)" -eq 0 ]; then
    rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3
  elif command -v sudo >/dev/null 2>&1; then
    echo "Removing privileged TUN helper (/usr/local/bin/blindvpn & sudoers rule)..."
    if sudo -n true 2>/dev/null; then
      sudo rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3 2>/dev/null || true
    elif ( : </dev/tty ) 2>/dev/null; then
      { sudo rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3; } </dev/tty 2>/dev/null || true
    fi
  fi
fi

echo "BlindVPN has been completely uninstalled."
