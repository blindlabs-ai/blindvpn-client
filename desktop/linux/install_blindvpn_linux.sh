#!/bin/sh
# BlindVPN Native Linux Installer, Auto-Updater & Uninstaller (x86_64 & ARM64, SHA-256 verified)
# Pure POSIX /bin/sh (compatible with sh, dash, bash, zsh). Zero external dependencies.
set -eu

ENABLE_TUN=1
FROM_SOURCE=0
ACTION="install"
while [ "$#" -gt 0 ]; do
  arg="$1"
  shift
  case "$arg" in
    --enable-tun) ENABLE_TUN=1 ;;
    --no-tun) ENABLE_TUN=0 ;;
    --from-source) FROM_SOURCE=1 ;;
    --update|update) ACTION="update" ;;
    --uninstall|uninstall) ACTION="uninstall" ;;
    -h|--help)
      echo "Usage: $0 [--no-tun] [--from-source] [--update] [--uninstall]"
      echo "  (default)      Install SHA-256 verified BlindVPN with L3 TUN + daily auto-updates + offline uninstaller"
      echo "  --no-tun       Skip privileged TUN helper setup (user-local SOCKS5 proxy mode only)"
      echo "  --from-source  Build locally with zero external crates (cargo build --release --bin blindvpn)"
      echo "  --update       Check and apply SHA-256 verified update in place"
      echo "  --uninstall    Remove BlindVPN binary, updater timer, desktop entries, and TUN helper"
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

PRIMARY_URL="${BLINDVPN_DOWNLOAD_BASE:-https://blindvpn.io/downloads}"
SECONDARY_URL="https://blindvpn.lol/downloads"
FALLBACK_URL="https://github.com/blindlabs-ai/blindvpn-client/releases/latest/download"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_SVG_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
ICON_PNG_DIR="${HOME}/.local/share/icons/hicolor/256x256/apps"
PIXMAP_DIR="${HOME}/.local/share/pixmaps"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}' | tr 'A-F' 'a-f'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}' | tr 'A-F' 'a-f'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}' | tr 'A-F' 'a-f'
  else
    echo "No SHA-256 tool found (expected sha256sum, shasum, or openssl)." >&2
    return 1
  fi
}

run_uninstall() {
  echo "Uninstalling BlindVPN..."
  pkill -x blindvpn >/dev/null 2>&1 || true
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --user disable --now blindvpn-update.timer >/dev/null 2>&1 || true
    rm -f "${SYSTEMD_USER_DIR}/blindvpn-update.timer" "${SYSTEMD_USER_DIR}/blindvpn-update.service"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f \
    "${BIN_DIR}/blindvpn" \
    "${BIN_DIR}/blindvpn-uninstall" \
    "${APP_DIR}/blindvpn.desktop" \
    "${APP_DIR}/blindvpn-uninstall.desktop" \
    "${ICON_SVG_DIR}/blindvpn.svg" \
    "${ICON_PNG_DIR}/blindvpn.png" \
    "${PIXMAP_DIR}/blindvpn.png"
  if [ -e /usr/local/bin/blindvpn ] || [ -e /etc/sudoers.d/blindvpn-l3 ]; then
    if [ "$(id -u)" -eq 0 ]; then
      rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3
    elif command -v sudo >/dev/null 2>&1; then
      if sudo -n true 2>/dev/null; then
        sudo rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3 2>/dev/null || true
      elif ( : </dev/tty ) 2>/dev/null; then
        { sudo rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3; } </dev/tty 2>/dev/null || true
      fi
    fi
  fi
  echo "BlindVPN has been completely uninstalled."
}

if [ "$ACTION" = "uninstall" ]; then
  run_uninstall
  exit 0
fi

if [ "$ACTION" = "update" ]; then
  if [ -x "${BIN_DIR}/blindvpn" ]; then
    exec "${BIN_DIR}/blindvpn" update
  fi
  echo "BlindVPN is not installed yet; running fresh install..."
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARTIFACT="blindvpn-linux-x86_64" ;;
  aarch64|arm64) ARTIFACT="blindvpn-linux-aarch64" ;;
  *) echo "Unsupported Linux arch: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$BIN_DIR" "$APP_DIR" "$ICON_SVG_DIR" "$ICON_PNG_DIR" "$PIXMAP_DIR"
TMP="$(mktemp)"
TMP_PNG="$(mktemp)"
TMP_SUMS="$(mktemp)"
trap 'rm -f "$TMP" "$TMP_PNG" "$TMP_SUMS"' EXIT

ACTIVE_BASE=""
VERIFIED_BIN=""
ACTUAL=""

try_download_verified() {
  base="$1"
  if ! command -v curl >/dev/null 2>&1; then
    return 1
  fi
  if ! curl -fsSL --connect-timeout 10 --max-time 20 "${base}/SHA256SUMS" -o "$TMP_SUMS" 2>/dev/null; then
    return 1
  fi
  expected="$(awk -v f="$ARTIFACT" '{n=$2; sub(/^\*/, "", n); if (n==f) {print $1; exit}}' "$TMP_SUMS" | tr 'A-F' 'a-f')"
  if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
    return 1
  fi
  echo "Downloading ${ARTIFACT} from ${base}..."
  if ! curl -fsSL --connect-timeout 10 --max-time 60 "${base}/${ARTIFACT}" -o "$TMP" 2>/dev/null; then
    return 1
  fi
  actual="$(sha256_file "$TMP")"
  if [ "$actual" != "$expected" ]; then
    echo "SHA-256 verification failed for ${ARTIFACT}! expected=${expected} actual=${actual}" >&2
    exit 1
  fi
  chmod 0755 "$TMP"
  ACTIVE_BASE="$base"
  ACTUAL="$actual"
  VERIFIED_BIN="$TMP"
  return 0
}

if [ "$FROM_SOURCE" -eq 0 ]; then
  if ! try_download_verified "$PRIMARY_URL"; then
    if [ "$PRIMARY_URL" != "$SECONDARY_URL" ]; then
      try_download_verified "$SECONDARY_URL" || true
    fi
    if [ -z "$VERIFIED_BIN" ] && [ "$PRIMARY_URL" != "$FALLBACK_URL" ]; then
      try_download_verified "$FALLBACK_URL" || true
    fi
  fi
fi

if [ -z "$VERIFIED_BIN" ]; then
  if [ -f "./Cargo.toml" ] && grep -q 'name = "blindvpn"' ./Cargo.toml 2>/dev/null; then
    if ! command -v cargo >/dev/null 2>&1; then
      echo "Rust toolchain (cargo) is required to build BlindVPN from local source." >&2
      exit 1
    fi
    echo "Building zero-dependency BlindVPN from local source..."
    cargo build --release --offline --bin blindvpn 2>/dev/null || cargo build --release --bin blindvpn
    cp -f "./target/release/blindvpn" "$TMP"
    chmod 0755 "$TMP"
    ACTUAL="$(sha256_file "$TMP")"
    VERIFIED_BIN="$TMP"
  else
    echo "Could not download ${ARTIFACT} from ${PRIMARY_URL} or ${FALLBACK_URL}." >&2
    echo "Tip: clone https://github.com/blindlabs-ai/blindvpn-client and run ./desktop/linux/install_blindvpn_linux.sh --from-source" >&2
    exit 1
  fi
fi

"$VERIFIED_BIN" selftest

TUN_CONFIGURED=0
install_system_tun() {
  target_user="$1"
  if ! printf '%s' "$target_user" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$'; then
    return 1
  fi
  priv_cmd=""
  if [ "$(id -u)" -eq 0 ]; then
    priv_cmd="direct"
  elif command -v sudo >/dev/null 2>&1; then
    priv_cmd="sudo"
  elif command -v pkexec >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    priv_cmd="pkexec"
  else
    return 1
  fi

  setup_script="$(mktemp)"
  cat <<'SETUP' > "$setup_script"
#!/bin/sh
set -eu
SRC_BIN="$1"
TARGET_USER="$2"
install -o root -g root -m 0755 "$SRC_BIN" /usr/local/bin/blindvpn.new
mv -f /usr/local/bin/blindvpn.new /usr/local/bin/blindvpn
if [ -d /etc/sudoers.d ]; then
  TMP_SUD="/etc/sudoers.d/.blindvpn-l3.tmp.$$"
  cat <<EOF > "$TMP_SUD"
Defaults!/usr/local/bin/blindvpn env_reset, !env_keep, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface bvpn0
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface bvpn0 --kill-switch off
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface bvpn0 --kill-switch standard
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface bvpn0 --kill-switch strict
EOF
  chown root:root "$TMP_SUD"
  chmod 0440 "$TMP_SUD"
  if command -v visudo >/dev/null 2>&1; then
    if ! visudo -cf "$TMP_SUD" >/dev/null 2>&1; then
      rm -f "$TMP_SUD"
      exit 1
    fi
  fi
  mv -f "$TMP_SUD" /etc/sudoers.d/blindvpn-l3
fi
SETUP
  chmod 0755 "$setup_script"

  ok=0
  if [ "$priv_cmd" = "direct" ]; then
    sh "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
  elif [ "$priv_cmd" = "sudo" ]; then
    echo "Setting up one-time device-wide TUN + kill-switch helper (/usr/local/bin/blindvpn)..."
    if sudo -n true 2>/dev/null; then
      sudo sh "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
    elif ( : </dev/tty ) 2>/dev/null; then
      { sudo sh "$setup_script" "$VERIFIED_BIN" "$target_user"; } </dev/tty && ok=1 || ok=0
    elif command -v pkexec >/dev/null 2>&1 && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
      pkexec sh "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
    fi
  else
    echo "Setting up one-time device-wide TUN + kill-switch helper (/usr/local/bin/blindvpn)..."
    pkexec sh "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
  fi
  rm -f "$setup_script"
  [ "$ok" -eq 1 ]
}

if [ "$ENABLE_TUN" -eq 1 ]; then
  CURRENT_USER="$(id -un)"
  if install_system_tun "$CURRENT_USER"; then
    ln -sf /usr/local/bin/blindvpn "${BIN_DIR}/blindvpn"
    TUN_CONFIGURED=1
  else
    echo "Note: privileged TUN setup skipped; installing user-local binary (SOCKS5 proxy mode)." >&2
    install -m 0755 "$VERIFIED_BIN" "${BIN_DIR}/blindvpn"
  fi
else
  install -m 0755 "$VERIFIED_BIN" "${BIN_DIR}/blindvpn"
fi

# Install BlindVPN vector + PNG icons (local asset -> remote mirror -> embedded SVG fallback)
if [ -f "./desktop/assets/blindvpn.svg" ]; then
  cp -f "./desktop/assets/blindvpn.svg" "${ICON_SVG_DIR}/blindvpn.svg"
elif [ -z "$ACTIVE_BASE" ] || ! curl -fsSL "${ACTIVE_BASE}/blindvpn.svg" -o "${ICON_SVG_DIR}/blindvpn.svg" 2>/dev/null || [ ! -s "${ICON_SVG_DIR}/blindvpn.svg" ]; then
  cat <<'SVG' > "${ICON_SVG_DIR}/blindvpn.svg"
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#101d38"/><stop offset="100%" stop-color="#050a14"/></linearGradient>
    <linearGradient id="shield" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#34d399"/><stop offset="55%" stop-color="#10b981"/><stop offset="100%" stop-color="#22d3ee"/></linearGradient>
  </defs>
  <rect x="10" y="10" width="236" height="236" rx="54" fill="url(#bg)" stroke="#10b981" stroke-width="8"/>
  <path d="M128 42 L198 70 V126 C198 172 167 204 128 218 C89 204 58 172 58 126 V70 Z" fill="url(#shield)"/>
  <path d="M128 62 L180 83 V125 C180 160 157 185 128 197 C99 185 76 160 76 125 V83 Z" fill="#071122"/>
  <circle cx="128" cy="118" r="18" fill="url(#shield)"/>
  <path d="M120 132 H136 L140 164 H116 Z" fill="url(#shield)"/>
</svg>
SVG
fi
if [ -n "$ACTIVE_BASE" ] && curl -fsSL "${ACTIVE_BASE}/blindvpn.png" -o "$TMP_PNG" 2>/dev/null && [ -s "$TMP_PNG" ]; then
  install -m 0644 "$TMP_PNG" "${ICON_PNG_DIR}/blindvpn.png"
  install -m 0644 "$TMP_PNG" "${PIXMAP_DIR}/blindvpn.png"
fi

# Install 100% self-contained offline uninstaller helper & desktop entries
cat <<'UNINST' > "${BIN_DIR}/blindvpn-uninstall"
#!/bin/sh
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
    if sudo -n true 2>/dev/null; then
      sudo rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3 2>/dev/null || true
    elif ( : </dev/tty ) 2>/dev/null; then
      { sudo rm -f /usr/local/bin/blindvpn /etc/sudoers.d/blindvpn-l3; } </dev/tty 2>/dev/null || true
    fi
  fi
fi
echo "BlindVPN has been completely uninstalled."
UNINST
chmod 0755 "${BIN_DIR}/blindvpn-uninstall"

cat <<EOF > "${APP_DIR}/blindvpn.desktop"
[Desktop Entry]
Type=Application
Name=BlindVPN
GenericName=VPN Client
Comment=Privacy that makes your internet better (A blindlabs.ai product)
Exec=${BIN_DIR}/blindvpn desktop
Icon=blindvpn
StartupWMClass=BlindVPN
Terminal=false
Categories=Network;Security;
EOF

cat <<EOF > "${APP_DIR}/blindvpn-uninstall.desktop"
[Desktop Entry]
Type=Application
Name=Uninstall BlindVPN
Comment=Remove BlindVPN cleanly
Exec=${BIN_DIR}/blindvpn-uninstall
Icon=blindvpn
Terminal=true
Categories=System;Settings;
EOF

# Register daily SHA-256 verified auto-update timer via systemd user units
if command -v systemctl >/dev/null 2>&1; then
  mkdir -p "$SYSTEMD_USER_DIR"
  cat <<EOF > "${SYSTEMD_USER_DIR}/blindvpn-update.service"
[Unit]
Description=BlindVPN SHA-256 Verified Auto-Update

[Service]
Type=oneshot
ExecStart=${BIN_DIR}/blindvpn update
EOF
  cat <<'EOF' > "${SYSTEMD_USER_DIR}/blindvpn-update.timer"
[Unit]
Description=Daily BlindVPN Auto-Update Check

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  systemctl --user enable --now blindvpn-update.timer >/dev/null 2>&1 || true
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi
if command -v kbuildsycoca6 >/dev/null 2>&1; then
  kbuildsycoca6 --noincremental >/dev/null 2>&1 || true
elif command -v kbuildsycoca5 >/dev/null 2>&1; then
  kbuildsycoca5 --noincremental >/dev/null 2>&1 || true
fi

echo "Verified SHA-256 (${ACTUAL}) and installed BlindVPN with desktop icon and daily auto-updates."
if [ "$TUN_CONFIGURED" -eq 1 ]; then
  echo "Dual-stack IPv4+IPv6 L3 TUN enabled by default (kill-switch Off by default; configurable in BlindVPN Settings)."
else
  echo "Installed in user-local proxy mode. Re-run with sudo access to enable dual-stack L3 TUN + optional kill-switch."
fi
echo "Uninstall anytime: ${BIN_DIR}/blindvpn-uninstall"
echo "Launch from your application menu (BlindVPN) or run: ${BIN_DIR}/blindvpn desktop"
