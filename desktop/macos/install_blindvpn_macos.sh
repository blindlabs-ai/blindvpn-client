#!/usr/bin/env bash
# BlindVPN Native macOS Installer (Apple Silicon arm64 & Intel x86_64)
# Default-on dual-stack L3 utun setup with visudo-validated least-privilege sudoers.
set -euo pipefail

ENABLE_TUN=1
for arg in "$@"; do
  case "$arg" in
    --enable-tun) ENABLE_TUN=1 ;;
    --no-tun) ENABLE_TUN=0 ;;
    -h|--help)
      echo "Usage: $0 [--no-tun]"
      echo "  (default)  Install BlindVPN with dual-stack IPv4+IPv6 L3 utun enabled (kill-switch Off by default)"
      echo "  --no-tun   Skip privileged utun helper setup (user-local system proxy mode only)"
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

BASE_URL="${BLINDVPN_DOWNLOAD_BASE:-https://blindvpn.lol/downloads}"
APP_DIR="/Applications/BlindVPN.app"
BUILD_DIR="${TMPDIR:-/tmp}/blindvpn-macos-build"
BIN_STAGE="${TMPDIR:-/tmp}/blindvpn-macos-bin.$$"
SUMS_STAGE="${TMPDIR:-/tmp}/blindvpn-macos-sums.$$"
trap 'rm -f "$BIN_STAGE" "$SUMS_STAGE"' EXIT

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ARTIFACT="blindvpn-macos-arm64" ;;
  x86_64|amd64) ARTIFACT="blindvpn-macos-x86_64" ;;
  *) echo "Unsupported macOS arch: $ARCH" >&2; exit 1 ;;
esac

VERIFIED_BIN=""
if curl -fsSL "${BASE_URL}/SHA256SUMS" -o "$SUMS_STAGE" 2>/dev/null; then
  EXPECTED="$(awk -v f="$ARTIFACT" '$2==f {print $1}' "$SUMS_STAGE" | head -n1 | tr 'A-F' 'a-f')"
  if [[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Downloading ${ARTIFACT}..."
    if curl -fsSL "${BASE_URL}/${ARTIFACT}" -o "$BIN_STAGE"; then
      ACTUAL="$(shasum -a 256 "$BIN_STAGE" | awk '{print $1}' | tr 'A-F' 'a-f')"
      if [[ "$ACTUAL" != "$EXPECTED" ]]; then
        echo "SHA-256 verification failed! expected=${EXPECTED} actual=${ACTUAL}" >&2
        exit 1
      fi
      chmod 0755 "$BIN_STAGE"
      VERIFIED_BIN="$BIN_STAGE"
    fi
  fi
fi

if [[ -z "$VERIFIED_BIN" ]]; then
  if [[ -f "./Cargo.toml" ]] && grep -q 'name = "blindvpn"' ./Cargo.toml 2>/dev/null; then
    if ! command -v cargo >/dev/null 2>&1; then
      echo "Rust toolchain (cargo) is required to build BlindVPN from local source." >&2
      exit 1
    fi
    echo "Prebuilt ${ARTIFACT} unavailable (404/unsigned); building from local source..."
    cargo build --release --bin blindvpn
    cp -f "./target/release/blindvpn" "$BIN_STAGE"
    chmod 0755 "$BIN_STAGE"
    VERIFIED_BIN="$BIN_STAGE"
  else
    echo "Prebuilt ${ARTIFACT} is not yet published in ${BASE_URL}/SHA256SUMS (macOS release artifact returned 404 or missing)." >&2
    echo "To install from a local BlindVPN source checkout, run this script from the blindvpn crate root." >&2
    exit 1
  fi
fi

if command -v codesign >/dev/null 2>&1; then
  if codesign --verify --strict "$VERIFIED_BIN" >/dev/null 2>&1; then
    echo "Code signature check: signed"
  else
    echo "Code signature check: unsigned/local build (Gatekeeper may require manual approval for downloaded binaries)"
  fi
fi

"$VERIFIED_BIN" selftest

TUN_CONFIGURED=0
install_system_tun() {
  local target_user="$1"
  if [[ ! "$target_user" =~ ^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$ ]]; then
    return 1
  fi
  if [[ "${EUID:-$(id -u)}" -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
    return 1
  fi

  local setup_script
  setup_script="$(mktemp)"
  cat <<'SETUP' > "$setup_script"
#!/usr/bin/env bash
set -euo pipefail
SRC_BIN="$1"
TARGET_USER="$2"
mkdir -p /usr/local/bin /etc/sudoers.d
install -o root -g wheel -m 0755 "$SRC_BIN" /usr/local/bin/blindvpn.new
mv -f /usr/local/bin/blindvpn.new /usr/local/bin/blindvpn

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
if ! command -v visudo >/dev/null 2>&1; then
  rm -f "$TMP_SUD"
  exit 1
fi
if ! visudo -cf "$TMP_SUD" >/dev/null 2>&1; then
  rm -f "$TMP_SUD"
  exit 1
fi
mv -f "$TMP_SUD" /etc/sudoers.d/blindvpn-l3
SETUP
  chmod 0755 "$setup_script"

  local ok=0
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    bash "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
  else
    echo "Setting up one-time device-wide utun + scutil DNS + pf kill-switch helper (/usr/local/bin/blindvpn)..."
    if sudo -n true 2>/dev/null; then
      sudo bash "$setup_script" "$VERIFIED_BIN" "$target_user" && ok=1 || ok=0
    elif [[ -r /dev/tty ]]; then
      sudo bash "$setup_script" "$VERIFIED_BIN" "$target_user" </dev/tty && ok=1 || ok=0
    fi
  fi
  rm -f "$setup_script"
  [[ "$ok" -eq 1 ]]
}

USER_BIN_DIR="$HOME/.local/bin"
mkdir -p "$USER_BIN_DIR"
if [[ "$ENABLE_TUN" -eq 1 ]]; then
  CURRENT_USER="$(id -un)"
  if install_system_tun "$CURRENT_USER"; then
    ln -sf /usr/local/bin/blindvpn "${USER_BIN_DIR}/blindvpn"
    TUN_CONFIGURED=1
    if command -v sudo >/dev/null 2>&1; then
      sudo -n -l /usr/local/bin/blindvpn l3-connect --pass-stdin --iface utun >/dev/null 2>&1 || true
    fi
  else
    echo "Note: privileged utun setup skipped; installing user-local binary (system proxy mode)." >&2
    install -m 0755 "$VERIFIED_BIN" "${USER_BIN_DIR}/blindvpn"
  fi
else
  install -m 0755 "$VERIFIED_BIN" "${USER_BIN_DIR}/blindvpn"
fi

if ! mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources" 2>/dev/null; then
  APP_DIR="${HOME}/Applications/BlindVPN.app"
  mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
fi
cp -f "$VERIFIED_BIN" "${APP_DIR}/Contents/MacOS/blindvpn-bin"
chmod 0755 "${APP_DIR}/Contents/MacOS/blindvpn-bin"

ICON_DST="${APP_DIR}/Contents/Resources/BlindVPN.icns"
if [[ -f "./desktop/assets/blindvpn.icns" ]]; then
  cp -f "./desktop/assets/blindvpn.icns" "$ICON_DST"
elif [[ -f "${BUILD_DIR}/desktop/assets/blindvpn.icns" ]]; then
  cp -f "${BUILD_DIR}/desktop/assets/blindvpn.icns" "$ICON_DST"
else
  curl -fsSL "${BASE_URL}/blindvpn.icns" -o "$ICON_DST" 2>/dev/null || true
fi

cat <<'LAUNCH' > "${APP_DIR}/Contents/MacOS/BlindVPN"
#!/usr/bin/env bash
exec "$(dirname "$0")/blindvpn-bin" desktop
LAUNCH
chmod 0755 "${APP_DIR}/Contents/MacOS/BlindVPN"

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
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

touch "${APP_DIR}" || true
LSREG="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ -x "$LSREG" ]]; then
  "$LSREG" -f "${APP_DIR}" >/dev/null 2>&1 || true
fi

echo "Installed ${APP_DIR} ($(du -sh "${APP_DIR}" | awk '{print $1}'))"
if [[ "$TUN_CONFIGURED" -eq 1 ]]; then
  echo "Dual-stack IPv4+IPv6 L3 TUN enabled by default (kill-switch Off by default; configurable in BlindVPN Settings)."
else
  echo "Installed in user-local system proxy mode. Re-run with sudo access to enable dual-stack L3 utun + optional kill-switch."
fi
echo "Launch with: open -a BlindVPN"
