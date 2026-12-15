#!/bin/sh
# BlindVPN Native macOS Installer, Auto-Updater & Uninstaller (Apple Silicon arm64 & Intel x86_64)
# Pure POSIX /bin/sh (compatible with macOS /bin/sh, /bin/bash 3.2.57, zsh, and dash).
# Zero external dependencies.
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
      echo "  (default)      Install or upgrade BlindVPN with dual-stack L3 utun + daily SHA-256 auto-updates"
      echo "  --no-tun       Skip privileged utun helper setup (user-local mode)"
      echo "  --from-source  Build locally with zero external crates (cargo build --release --bin blindvpn)"
      echo "  --update       Check and apply SHA-256 verified update in place"
      echo "  --uninstall    Remove BlindVPN.app, CLI, LaunchAgent updater, and utun helper cleanly"
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

PRIMARY_URL="${BLINDVPN_DOWNLOAD_BASE:-https://blindvpn.io/downloads}"
SECONDARY_URL="https://blindvpn.lol/downloads"
FALLBACK_URL="https://github.com/blindlabs-ai/blindvpn-client/releases/latest/download"
APP_DIR="/Applications/BlindVPN.app"
PRIV_BIN="/usr/local/bin/blindvpn"
USER_BIN_DIR="${HOME}/.local/bin"
LA_PLIST="${HOME}/Library/LaunchAgents/ai.blindlabs.blindvpn.updater.plist"
TMP_ROOT="${TMPDIR:-/tmp}"
TMP_ROOT="${TMP_ROOT%/}"

has_tty() {
  ( : </dev/tty ) 2>/dev/null
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}' | tr 'A-F' 'a-f'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}' | tr 'A-F' 'a-f'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}' | tr 'A-F' 'a-f'
  else
    echo "No SHA-256 tool found (expected shasum, sha256sum, or openssl)." >&2
    return 1
  fi
}

if [ "$ACTION" = "uninstall" ]; then
  echo "Uninstalling BlindVPN..."
  pkill -x BlindVPN >/dev/null 2>&1 || true
  pkill -x blindvpn-bin >/dev/null 2>&1 || true
  pkill -x blindvpn-arm64 >/dev/null 2>&1 || true
  pkill -x blindvpn-x86_64 >/dev/null 2>&1 || true
  pkill -x blindvpn >/dev/null 2>&1 || true
  if [ -f "$LA_PLIST" ]; then
    launchctl unload "$LA_PLIST" >/dev/null 2>&1 || true
    rm -f "$LA_PLIST"
  fi
  rm -rf "/Applications/BlindVPN.app" "${HOME}/Applications/BlindVPN.app" 2>/dev/null || true
  rm -f "${USER_BIN_DIR}/blindvpn" "${USER_BIN_DIR}/blindvpn-uninstall"
  if [ -e /Library/Application\ Support/BlindVPN ] || [ -e /etc/sudoers.d/blindvpn-l3 ] || [ -e /usr/local/bin/blindvpn ]; then
    if [ "$(id -u)" -eq 0 ]; then
      rm -rf "/Library/Application Support/BlindVPN"
      rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn
    elif command -v sudo >/dev/null 2>&1; then
      if sudo -n true 2>/dev/null; then
        sudo rm -rf "/Library/Application Support/BlindVPN" 2>/dev/null || true
        sudo rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn 2>/dev/null || true
      elif has_tty; then
        { sudo rm -rf "/Library/Application Support/BlindVPN" && sudo rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn; } </dev/tty 2>/dev/null || true
      fi
    fi
  fi
  echo "BlindVPN completely uninstalled."
  exit 0
fi

if [ "$ACTION" = "update" ]; then
  for cand in "${APP_DIR}/Contents/MacOS/BlindVPN" "${HOME}/Applications/BlindVPN.app/Contents/MacOS/BlindVPN" "${USER_BIN_DIR}/blindvpn"; do
    if [ -x "$cand" ]; then
      exec "$cand" update
    fi
  done
  echo "BlindVPN is not installed yet; running fresh install..."
fi

STAGE_DIR="$(mktemp -d "${TMP_ROOT}/blindvpn-macos.XXXXXX")"
BIN_STAGE="${STAGE_DIR}/blindvpn-bin"
SUMS_STAGE="${STAGE_DIR}/SHA256SUMS"
trap 'rm -rf "$STAGE_DIR"' EXIT

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ARTIFACT="blindvpn-macos-arm64" ;;
  x86_64|amd64) ARTIFACT="blindvpn-macos-x86_64" ;;
  *) echo "Unsupported macOS arch: $ARCH" >&2; exit 1 ;;
esac

ACTIVE_BASE=""
VERIFIED_BIN=""
try_download_verified() {
  base="$1"
  if ! command -v curl >/dev/null 2>&1; then
    return 1
  fi
  if ! curl -fsSL --connect-timeout 10 --max-time 20 "${base}/SHA256SUMS" -o "$SUMS_STAGE" 2>/dev/null; then
    return 1
  fi
  expected="$(awk -v f="$ARTIFACT" '{n=$2; sub(/^\*/, "", n); if (n==f) {print $1; exit}}' "$SUMS_STAGE" | tr 'A-F' 'a-f')"
  if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
    return 1
  fi
  echo "Downloading ${ARTIFACT} from ${base}..."
  if ! curl -fsSL --connect-timeout 10 --max-time 60 "${base}/${ARTIFACT}" -o "$BIN_STAGE" 2>/dev/null; then
    return 1
  fi
  actual="$(sha256_file "$BIN_STAGE")"
  if [ "$actual" != "$expected" ]; then
    echo "SHA-256 verification failed! expected=${expected} actual=${actual}" >&2
    exit 1
  fi
  chmod 0755 "$BIN_STAGE"
  ACTIVE_BASE="$base"
  VERIFIED_BIN="$BIN_STAGE"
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
    cp -f "./target/release/blindvpn" "$BIN_STAGE"
    chmod 0755 "$BIN_STAGE"
    VERIFIED_BIN="$BIN_STAGE"
  else
    echo "Could not download ${ARTIFACT} from ${PRIMARY_URL} or ${FALLBACK_URL}." >&2
    echo "Tip: clone https://github.com/blindlabs-ai/blindvpn-client and run ./desktop/macos/install_blindvpn_macos.sh --from-source" >&2
    exit 1
  fi
fi

"$VERIFIED_BIN" selftest

TUN_CONFIGURED=0
install_system_tun() {
  target_user="$1"
  if ! printf '%s' "$target_user" | grep -Eq '^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$'; then
    return 1
  fi
  uid_now="$(id -u)"
  if [ "$uid_now" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
    return 1
  fi

  setup_script="$(mktemp "${TMP_ROOT}/blindvpn-setup.XXXXXX")"
  cat <<'SETUP' > "$setup_script"
#!/bin/sh
set -eu
SRC_BIN="$1"
TARGET_USER="$2"
PRIV_BIN="/usr/local/bin/blindvpn"

install -d -o root -g wheel -m 0755 /usr/local/bin
mkdir -p /etc/sudoers.d
install -o root -g wheel -m 0755 "$SRC_BIN" "${PRIV_BIN}.new"
mv -f "${PRIV_BIN}.new" "$PRIV_BIN"

TMP_SUD="$(mktemp /etc/sudoers.d/.blindvpn-l3.tmp.XXXXXX)"
cat <<EOF > "$TMP_SUD"
Defaults!/usr/local/bin/blindvpn env_reset, !env_keep, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface utun
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface utun --kill-switch off
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface utun --kill-switch standard
${TARGET_USER} ALL=(root) NOPASSWD: /usr/local/bin/blindvpn l3-connect --pass-stdin --iface utun --kill-switch strict
EOF
chown root:wheel "$TMP_SUD"
chmod 0440 "$TMP_SUD"
if ! command -v visudo >/dev/null 2>&1 || ! visudo -cf "$TMP_SUD" >/dev/null 2>&1; then
  rm -f "$TMP_SUD"
  exit 1
fi
mv -f "$TMP_SUD" /etc/sudoers.d/blindvpn-l3
SETUP
  chmod 0755 "$setup_script"

  ok=0
  if [ "$uid_now" -eq 0 ]; then
    sh "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
  else
    echo "Setting up one-time device-wide utun helper (${PRIV_BIN})..."
    if sudo -n true 2>/dev/null; then
      sudo sh "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
    elif has_tty; then
      { sudo sh "$setup_script" "$VERIFIED_BIN" "$target_user"; } </dev/tty && ok=1 || ok=0
    fi
  fi
  rm -f "$setup_script"
  [ "$ok" -eq 1 ]
}

mkdir -p "$USER_BIN_DIR"
if [ "$ENABLE_TUN" -eq 1 ]; then
  CURRENT_USER="$(id -un)"
  if install_system_tun "$CURRENT_USER"; then
    rm -f "${USER_BIN_DIR}/blindvpn"
    ln -sf "$PRIV_BIN" "${USER_BIN_DIR}/blindvpn"
    TUN_CONFIGURED=1
  else
    echo "Note: privileged utun setup skipped; installing user-local binary (system proxy fallback)." >&2
    rm -f "${USER_BIN_DIR}/blindvpn"
    install -m 0755 "$VERIFIED_BIN" "${USER_BIN_DIR}/blindvpn.new"
    mv -f "${USER_BIN_DIR}/blindvpn.new" "${USER_BIN_DIR}/blindvpn"
  fi
else
  rm -f "${USER_BIN_DIR}/blindvpn"
  install -m 0755 "$VERIFIED_BIN" "${USER_BIN_DIR}/blindvpn.new"
  mv -f "${USER_BIN_DIR}/blindvpn.new" "${USER_BIN_DIR}/blindvpn"
fi

TMP_UNINST="$(mktemp "${USER_BIN_DIR}/.blindvpn-uninstall.XXXXXX")"
cat <<'UNINST' > "$TMP_UNINST"
#!/bin/sh
set -eu
echo "Uninstalling BlindVPN..."
pkill -x blindvpn-bin >/dev/null 2>&1 || true
pkill -x blindvpn-arm64 >/dev/null 2>&1 || true
pkill -x blindvpn-x86_64 >/dev/null 2>&1 || true
pkill -x BlindVPN >/dev/null 2>&1 || true
pkill -x blindvpn >/dev/null 2>&1 || true
LA_PLIST="${HOME}/Library/LaunchAgents/ai.blindlabs.blindvpn.updater.plist"
if [ -f "$LA_PLIST" ]; then
  launchctl unload "$LA_PLIST" >/dev/null 2>&1 || true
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
    if sudo -n true 2>/dev/null; then
      sudo rm -rf "$PRIV_SUPPORT_DIR" 2>/dev/null || true
      sudo rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn 2>/dev/null || true
    elif ( : </dev/tty ) 2>/dev/null; then
      { sudo rm -rf "$PRIV_SUPPORT_DIR" && sudo rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn; } </dev/tty 2>/dev/null || true
    fi
  fi
fi
echo "BlindVPN completely uninstalled."
UNINST
chmod 0755 "$TMP_UNINST"
mv -f "$TMP_UNINST" "${USER_BIN_DIR}/blindvpn-uninstall"

if ! mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources" 2>/dev/null \
  || [ ! -w "${APP_DIR}/Contents/MacOS" ] \
  || [ ! -w "${APP_DIR}/Contents/Resources" ]; then
  APP_DIR="${HOME}/Applications/BlindVPN.app"
  mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
fi

rm -f "${APP_DIR}/Contents/MacOS/blindvpn-arm64" "${APP_DIR}/Contents/MacOS/blindvpn-x86_64" "${APP_DIR}/Contents/MacOS/blindvpn-bin" 2>/dev/null || true
install -m 0755 "$VERIFIED_BIN" "${APP_DIR}/Contents/MacOS/BlindVPN.new"
mv -f "${APP_DIR}/Contents/MacOS/BlindVPN.new" "${APP_DIR}/Contents/MacOS/BlindVPN"

ICON_DST="${APP_DIR}/Contents/Resources/BlindVPN.icns"
if [ -f "./desktop/assets/blindvpn.icns" ]; then
  cp -f "./desktop/assets/blindvpn.icns" "$ICON_DST"
elif [ -n "$ACTIVE_BASE" ]; then
  curl -fsSL "${ACTIVE_BASE}/blindvpn.icns" -o "$ICON_DST" 2>/dev/null || true
fi

cat <<'PLIST' > "${APP_DIR}/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>BlindVPN</string>
  <key>CFBundleIconFile</key><string>BlindVPN</string>
  <key>CFBundleIdentifier</key><string>ai.blindlabs.blindvpn</string>
  <key>CFBundleName</key><string>BlindVPN</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.2.0</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

mkdir -p "${HOME}/Library/LaunchAgents"
cat <<EOF > "$LA_PLIST"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.blindlabs.blindvpn.updater</string>
  <key>ProgramArguments</key>
  <array>
    <string>${APP_DIR}/Contents/MacOS/BlindVPN</string>
    <string>update</string>
  </array>
  <key>StartInterval</key><integer>86400</integer>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
EOF
if command -v launchctl >/dev/null 2>&1; then
  launchctl unload "$LA_PLIST" >/dev/null 2>&1 || true
  launchctl load "$LA_PLIST" >/dev/null 2>&1 || true
fi

if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "${APP_DIR}" >/dev/null 2>&1 || true
fi
touch "${APP_DIR}" || true
LSREG="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [ -x "$LSREG" ]; then
  "$LSREG" -f "${APP_DIR}" >/dev/null 2>&1 || true
fi

echo "Installed ${APP_DIR} (auto-updates enabled)."
if [ "$TUN_CONFIGURED" -eq 1 ]; then
  echo "Dual-stack IPv4+IPv6 L3 TUN enabled by default."
else
  echo "Installed in user-local mode (CLI: ${USER_BIN_DIR}/blindvpn)."
fi
echo "Uninstall anytime: ${USER_BIN_DIR}/blindvpn-uninstall"
if [ "${BLINDVPN_NO_LAUNCH:-0}" != "1" ]; then
  echo "Launching BlindVPN..."
  open "${APP_DIR}" >/dev/null 2>&1 || echo "Launch with: open -a BlindVPN"
fi
