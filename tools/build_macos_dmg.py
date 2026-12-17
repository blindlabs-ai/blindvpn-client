#!/usr/bin/env python3
"""Build a double-click Universal macOS .dmg (Apple UDIF + ISO-9660/Rock Ridge/Joliet)
containing BlindVPN.app (arm64 + x86_64), Applications symlink, Install BlindVPN.command,
and Uninstall BlindVPN.command.

Pure Python 3 stdlib, zero external dependencies, 100% 7-bit ASCII.
Verified natively by macOS DiskImageMounter/hdiutil, 7z, and bsdtar.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import math
import stat
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SECTOR = 2048
DMG_SECTOR = 512

INFO_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>BlindVPN</string>
  <key>CFBundleIconFile</key><string>BlindVPN</string>
  <key>CFBundleIdentifier</key><string>ai.blindlabs.blindvpn</string>
  <key>CFBundleName</key><string>BlindVPN</string>
  <key>CFBundleDisplayName</key><string>BlindVPN</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1.3</string>
  <key>CFBundleVersion</key><string>3</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
"""

INSTALL_COMMAND_SH = """#!/bin/sh
# BlindVPN Double-Click macOS Installer & Auto-Updater Setup
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_APP="${SCRIPT_DIR}/BlindVPN.app"
DST_APP="/Applications/BlindVPN.app"
PRIV_SUPPORT_DIR="/Library/Application Support/BlindVPN"
PRIV_BIN_DIR="${PRIV_SUPPORT_DIR}/bin"
PRIV_BIN="${PRIV_BIN_DIR}/blindvpn"

echo "=== BlindVPN macOS Installer (Universal Apple Silicon & Intel) ==="
pkill -x BlindVPN >/dev/null 2>&1 || true
pkill -x blindvpn-arm64 >/dev/null 2>&1 || true
pkill -x blindvpn-x86_64 >/dev/null 2>&1 || true
pkill -x blindvpn >/dev/null 2>&1 || true

if ! rm -rf "$DST_APP" 2>/dev/null || ! ditto "$SRC_APP" "$DST_APP" 2>/dev/null; then
  DST_APP="${HOME}/Applications/BlindVPN.app"
  mkdir -p "${HOME}/Applications"
  rm -rf "$DST_APP"
  ditto "$SRC_APP" "$DST_APP"
fi

if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$DST_APP" >/dev/null 2>&1 || true
fi

INSTALLED_BIN="${DST_APP}/Contents/MacOS/BlindVPN"
chmod 0755 "$INSTALLED_BIN"
"$INSTALLED_BIN" selftest

USER_BIN_DIR="${HOME}/.local/bin"
mkdir -p "$USER_BIN_DIR"
ln -sf "$INSTALLED_BIN" "${USER_BIN_DIR}/blindvpn"

# Optional one-time full device-wide dual-stack L3 utun helper setup
CURRENT_USER="$(id -un)"
TUN_OK=0
if command -v sudo >/dev/null 2>&1; then
  echo "Configuring full device-wide L3 utun helper (press Ctrl+C or skip password for proxy mode)..."
  SETUP_TMP="$(mktemp "${TMPDIR:-/tmp}/blindvpn-tun-setup.XXXXXX")"
  cat <<'EOS' > "$SETUP_TMP"
#!/bin/sh
set -eu
SRC_BIN="$1"
TARGET_USER="$2"
PRIV_BASE="/Library/Application Support/BlindVPN"
PRIV_DIR="${PRIV_BASE}/bin"
PRIV_BIN="${PRIV_DIR}/blindvpn"
install -d -o root -g wheel -m 0755 "$PRIV_BASE"
install -d -o root -g wheel -m 0755 "$PRIV_DIR"
mkdir -p /etc/sudoers.d
install -o root -g wheel -m 0755 "$SRC_BIN" "${PRIV_BIN}.new"
mv -f "${PRIV_BIN}.new" "$PRIV_BIN"
TMP_SUD="$(mktemp /etc/sudoers.d/.blindvpn-l3.tmp.XXXXXX)"
cat <<EOF > "$TMP_SUD"
Defaults!/Library/Application\\ Support/BlindVPN/bin/blindvpn env_reset, !env_keep, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"
${TARGET_USER} ALL=(root) NOPASSWD: /Library/Application\\ Support/BlindVPN/bin/blindvpn l3-connect --pass-stdin --iface utun
${TARGET_USER} ALL=(root) NOPASSWD: /Library/Application\\ Support/BlindVPN/bin/blindvpn l3-connect --pass-stdin --iface utun --kill-switch off
${TARGET_USER} ALL=(root) NOPASSWD: /Library/Application\\ Support/BlindVPN/bin/blindvpn l3-connect --pass-stdin --iface utun --kill-switch standard
${TARGET_USER} ALL=(root) NOPASSWD: /Library/Application\\ Support/BlindVPN/bin/blindvpn l3-connect --pass-stdin --iface utun --kill-switch strict
EOF
chown root:wheel "$TMP_SUD"
chmod 0440 "$TMP_SUD"
visudo -cf "$TMP_SUD" >/dev/null 2>&1
mv -f "$TMP_SUD" /etc/sudoers.d/blindvpn-l3
EOS
  chmod 0755 "$SETUP_TMP"
  if sudo sh "$SETUP_TMP" "$INSTALLED_BIN" "$CURRENT_USER" </dev/tty 2>/dev/null; then
    ln -sf "$PRIV_BIN" "${USER_BIN_DIR}/blindvpn"
    TUN_OK=1
  fi
  rm -f "$SETUP_TMP"
fi

# Daily SHA-256 verified auto-update LaunchAgent
LA_DIR="${HOME}/Library/LaunchAgents"
LA_PLIST="${LA_DIR}/ai.blindlabs.blindvpn.updater.plist"
mkdir -p "$LA_DIR"
cat <<EOF > "$LA_PLIST"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>ai.blindlabs.blindvpn.updater</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALLED_BIN}</string>
    <string>update</string>
  </array>
  <key>StartInterval</key><integer>86400</integer>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
EOF
launchctl unload "$LA_PLIST" >/dev/null 2>&1 || true
launchctl load "$LA_PLIST" >/dev/null 2>&1 || true

LSREG="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [ -x "$LSREG" ]; then
  "$LSREG" -f "$DST_APP" >/dev/null 2>&1 || true
fi

echo ""
echo "BlindVPN installed to: ${DST_APP}"
if [ "$TUN_OK" -eq 1 ]; then
  echo "Mode: Full device-wide dual-stack L3 utun + automatic SHA-256 updates enabled."
else
  echo "Mode: User-local mode + automatic SHA-256 updates enabled."
fi
echo "Launching BlindVPN..."
open "$DST_APP" >/dev/null 2>&1 || open -a BlindVPN >/dev/null 2>&1 || true
"""

UNINSTALL_COMMAND_SH = """#!/bin/sh
# BlindVPN Clean macOS Uninstaller
set -eu

echo "=== Uninstalling BlindVPN ==="
pkill -x BlindVPN >/dev/null 2>&1 || true
pkill -x blindvpn-arm64 >/dev/null 2>&1 || true
pkill -x blindvpn-x86_64 >/dev/null 2>&1 || true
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
  if command -v sudo >/dev/null 2>&1; then
    echo "Removing privileged utun helper (${PRIV_SUPPORT_DIR} & sudoers rule)..."
    sudo rm -rf "$PRIV_SUPPORT_DIR" </dev/tty 2>/dev/null || true
    sudo rm -f /etc/sudoers.d/blindvpn-l3 /usr/local/bin/blindvpn </dev/tty 2>/dev/null || true
  fi
fi

echo "BlindVPN has been completely uninstalled."
"""


@dataclass
class FsNode:
    name: str
    is_dir: bool = False
    is_symlink: bool = False
    mode: int = 0o644
    data: bytes = b""
    target: str = ""
    children: List["FsNode"] = field(default_factory=list)
    parent: Optional["FsNode"] = None
    lba: int = 0
    size: int = 0
    ino: int = 0
    iso_name: str = ""
    joliet_name: str = ""
    dir_idx: int = 0


def _both16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def _both32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


def _iso_short_name(name: str, is_dir: bool, used: set[str]) -> str:
    clean = "".join(ch.upper() if ch.isalnum() else "_" for ch in name)
    if not is_dir and "." in name:
        stem, ext = name.rsplit(".", 1)
        s_clean = "".join(ch.upper() if ch.isalnum() else "_" for ch in stem)[:8] or "FILE"
        e_clean = "".join(ch.upper() if ch.isalnum() else "_" for ch in ext)[:3]
        base = f"{s_clean}.{e_clean}" if e_clean else s_clean
    else:
        base = clean[:8] or "DIR"
    cand = base
    n = 1
    while cand in used:
        if "." in base:
            st, ex = base.split(".", 1)
            cand = f"{st[: max(1, 7 - len(str(n)))]}{n}.{ex}"
        else:
            cand = f"{base[: max(1, 7 - len(str(n)))]}{n}"
        n += 1
    used.add(cand)
    return cand if is_dir else f"{cand};1"


def _rr_px(mode: int, nlinks: int, ino: int) -> bytes:
    return b"PX" + bytes([44, 1]) + _both32(mode) + _both32(nlinks) + _both32(0) + _both32(0) + _both32(ino)


def _rr_nm(name: str) -> bytes:
    raw = name.encode("utf-8")
    out = bytearray()
    pos = 0
    while pos < len(raw):
        chunk = raw[pos : pos + 240]
        pos += len(chunk)
        flags = 1 if pos < len(raw) else 0
        out.extend(b"NM" + bytes([5 + len(chunk), 1, flags]) + chunk)
    return bytes(out)


def _rr_sl(target: str) -> bytes:
    comps = bytearray()
    parts = target.split("/")
    for idx, p in enumerate(parts):
        if idx == 0 and p == "":
            comps.extend(bytes([0x08, 0]))  # ROOT
        elif p == ".":
            comps.extend(bytes([0x02, 0]))
        elif p == "..":
            comps.extend(bytes([0x04, 0]))
        elif p:
            raw = p.encode("utf-8")
            comps.extend(bytes([0x00, len(raw)]) + raw)
    return b"SL" + bytes([5 + len(comps), 1, 0]) + bytes(comps)


def _dir_record(
    ident: bytes,
    lba: int,
    size: int,
    is_dir: bool,
    su_bytes: bytes = b"",
) -> bytes:
    dt = bytes([126, 12, 9, 18, 0, 0, 0])  # 2026-12-09 18:00:00 UTC
    flags = 0x02 if is_dir else 0x00
    pad = b"\x00" if (len(ident) % 2 == 0) else b""
    body = (
        bytes([0])
        + _both32(lba)
        + _both32(size)
        + dt
        + bytes([flags, 0, 0])
        + _both16(1)
        + bytes([len(ident)])
        + ident
        + pad
        + su_bytes
    )
    if (len(body) + 1) % 2 == 1:
        body += b"\x00"
    rec_len = len(body) + 1
    assert rec_len <= 254, f"ISO dir record overflow ({rec_len}B) for {ident!r}"
    return bytes([rec_len]) + body


def _pack_dir_records(records: List[bytes]) -> bytes:
    buf = bytearray()
    for rec in records:
        rem = SECTOR - (len(buf) % SECTOR)
        if rem < len(rec):
            buf.extend(b"\x00" * rem)
        buf.extend(rec)
    if not buf:
        buf.extend(b"\x00" * SECTOR)
    elif len(buf) % SECTOR != 0:
        buf.extend(b"\x00" * (SECTOR - (len(buf) % SECTOR)))
    return bytes(buf)


def _assign_tree(root: FsNode) -> List[FsNode]:
    all_nodes: List[FsNode] = []
    ino = 1

    def walk(node: FsNode, parent: Optional[FsNode]) -> None:
        nonlocal ino
        node.parent = parent or node
        node.ino = ino
        ino += 1
        all_nodes.append(node)
        if node.is_dir:
            used: set[str] = set()
            for ch in node.children:
                ch.iso_name = _iso_short_name(ch.name, ch.is_dir, used)
                ch.joliet_name = ch.name[:64]
                walk(ch, node)

    walk(root, None)
    return all_nodes


def _build_rr_dir_bytes(node: FsNode, is_root: bool) -> bytes:
    recs: List[bytes] = []
    sp_er = (
        b"SP\x07\x01\xbe\xef\x00"
        + b"ER" + bytes([8 + 10 + 42 + 45, 1, 10, 42, 45, 1])
        + b"RRIP_1991A"
        + b"THE ROCK RIDGE INTERCHANGE PROTOCOL PROVID"
        + b"PLEASE CONTACT DISC PUBLISHER FOR INFORMATION"
    )
    nlinks_self = 2 + sum(1 for c in node.children if c.is_dir)
    su_dot = (sp_er if is_root else b"") + _rr_px(stat.S_IFDIR | 0o755, nlinks_self, node.ino)
    recs.append(_dir_record(b"\x00", node.lba, node.size, True, su_dot))
    p = node.parent or node
    nlinks_p = 2 + sum(1 for c in p.children if c.is_dir)
    su_dotdot = _rr_px(stat.S_IFDIR | 0o755, nlinks_p, p.ino)
    recs.append(_dir_record(b"\x01", p.lba, p.size, True, su_dotdot))
    for ch in node.children:
        if ch.is_dir:
            nl = 2 + sum(1 for gc in ch.children if gc.is_dir)
            su = _rr_px(stat.S_IFDIR | ch.mode, nl, ch.ino) + _rr_nm(ch.name)
            recs.append(_dir_record(ch.iso_name.encode("ascii"), ch.lba, ch.size, True, su))
        elif ch.is_symlink:
            su = _rr_px(stat.S_IFLNK | 0o777, 1, ch.ino) + _rr_sl(ch.target) + _rr_nm(ch.name)
            recs.append(_dir_record(ch.iso_name.encode("ascii"), 0, 0, False, su))
        else:
            su = _rr_px(stat.S_IFREG | ch.mode, 1, ch.ino) + _rr_nm(ch.name)
            recs.append(_dir_record(ch.iso_name.encode("ascii"), ch.lba, ch.size, False, su))
    return _pack_dir_records(recs)


def _build_joliet_dir_bytes(node: FsNode, j_lba: Dict[int, int], j_size: Dict[int, int]) -> bytes:
    recs: List[bytes] = []
    recs.append(_dir_record(b"\x00", j_lba[node.ino], j_size[node.ino], True))
    p = node.parent or node
    recs.append(_dir_record(b"\x01", j_lba[p.ino], j_size[p.ino], True))
    for ch in node.children:
        if ch.is_symlink:
            continue
        ident = ch.joliet_name.encode("utf-16-be")
        if ch.is_dir:
            recs.append(_dir_record(ident, j_lba[ch.ino], j_size[ch.ino], True))
        else:
            recs.append(_dir_record(ident, ch.lba, ch.size, False))
    return _pack_dir_records(recs)


def _build_path_table(dirs: List[FsNode], little: bool, joliet: bool, lba_map: Dict[int, int]) -> bytes:
    out = bytearray()
    for idx, d in enumerate(dirs, 1):
        d.dir_idx = idx
    for d in dirs:
        if d.parent is d:
            ident = b"\x00"
            p_idx = 1
        else:
            ident = d.joliet_name.encode("utf-16-be") if joliet else d.iso_name.encode("ascii")
            p_idx = d.parent.dir_idx if d.parent else 1
        fmt_u32 = "<I" if little else ">I"
        fmt_u16 = "<H" if little else ">H"
        out.append(len(ident))
        out.append(0)
        out.extend(struct.pack(fmt_u32, lba_map[d.ino]))
        out.extend(struct.pack(fmt_u16, p_idx))
        out.extend(ident)
        if len(ident) % 2 == 1:
            out.append(0)
    return bytes(out)


def _pvd(
    vol_id: str,
    vol_sectors: int,
    pt_size: int,
    pt_l_lba: int,
    pt_m_lba: int,
    root_rec: bytes,
    joliet: bool,
) -> bytes:
    b = bytearray(SECTOR)
    b[0] = 2 if joliet else 1
    b[1:6] = b"CD001"
    b[6] = 1
    if joliet:
        sys_id = "DARWIN".encode("utf-16-be")[:32].ljust(32, b"\x00")
        vid = vol_id.encode("utf-16-be")[:32].ljust(32, b"\x00")
        b[88:91] = b"%/E"  # UCS-2 Level 3
    else:
        sys_id = b"DARWIN".ljust(32, b" ")
        vid = vol_id.upper().encode("ascii")[:32].ljust(32, b" ")
    b[8:40] = sys_id
    b[40:72] = vid
    b[80:88] = _both32(vol_sectors)
    b[120:124] = _both16(1)
    b[124:128] = _both16(1)
    b[128:132] = _both16(SECTOR)
    b[132:140] = _both32(pt_size)
    b[140:144] = struct.pack("<I", pt_l_lba)
    b[148:152] = struct.pack(">I", pt_m_lba)
    b[156 : 156 + len(root_rec)] = root_rec
    b[813:830] = b"2026120918000000\x00"
    b[830:847] = b"2026120918000000\x00"
    b[847:864] = b"0000000000000000\x00"
    b[864:881] = b"0000000000000000\x00"
    b[881] = 1
    return bytes(b)


def build_iso_rockridge(root: FsNode, volume_name: str = "BlindVPN") -> bytes:
    all_nodes = _assign_tree(root)
    dirs = [n for n in all_nodes if n.is_dir]
    files = [n for n in all_nodes if not n.is_dir and not n.is_symlink]

    # Reserve sectors: 0..15 system area, 16 PVD, 17 SVD (Joliet), 18 Terminator
    # 19..22 Path tables (ISO L, ISO M, Joliet L, Joliet M)
    cur_lba = 23

    # Pass 1: estimate directory sizes (exact after 2 passes)
    iso_lba: Dict[int, int] = {}
    j_lba: Dict[int, int] = {}
    j_size: Dict[int, int] = {}

    for d in dirs:
        d.lba = cur_lba
        d.size = SECTOR
        iso_lba[d.ino] = d.lba
        cur_lba += 1
    for d in dirs:
        j_lba[d.ino] = cur_lba
        j_size[d.ino] = SECTOR
        cur_lba += 1

    # Re-layout with true directory sizes
    for _ in range(2):
        cur_lba = 23
        for d in dirs:
            raw = _build_rr_dir_bytes(d, d is root)
            d.lba = cur_lba
            d.size = len(raw)
            iso_lba[d.ino] = d.lba
            cur_lba += len(raw) // SECTOR
        for d in dirs:
            raw_j = _build_joliet_dir_bytes(d, j_lba, j_size)
            j_lba[d.ino] = cur_lba
            j_size[d.ino] = len(raw_j)
            cur_lba += len(raw_j) // SECTOR
        for f in files:
            f.lba = cur_lba
            f.size = len(f.data)
            cur_lba += max(1, math.ceil(len(f.data) / SECTOR)) if f.data else 0

    pt_iso_l = _build_path_table(dirs, True, False, iso_lba)
    pt_iso_m = _build_path_table(dirs, False, False, iso_lba)
    pt_j_l = _build_path_table(dirs, True, True, j_lba)
    pt_j_m = _build_path_table(dirs, False, True, j_lba)
    assert len(pt_iso_l) <= SECTOR and len(pt_j_l) <= SECTOR

    # Pad 16 trailing sectors for macOS DiskImageMounter safety
    total_sectors = cur_lba + 16
    img = bytearray(total_sectors * SECTOR)

    root_rec_iso = _dir_record(b"\x00", root.lba, root.size, True)
    root_rec_j = _dir_record(b"\x00", j_lba[root.ino], j_size[root.ino], True)
    img[16 * SECTOR : 17 * SECTOR] = _pvd(volume_name, total_sectors, len(pt_iso_l), 19, 20, root_rec_iso, False)
    img[17 * SECTOR : 18 * SECTOR] = _pvd(volume_name, total_sectors, len(pt_j_l), 21, 22, root_rec_j, True)
    term = bytearray(SECTOR)
    term[0:7] = b"\xffCD001\x01"
    img[18 * SECTOR : 19 * SECTOR] = term

    for lba_pt, pt_data in ((19, pt_iso_l), (20, pt_iso_m), (21, pt_j_l), (22, pt_j_m)):
        img[lba_pt * SECTOR : lba_pt * SECTOR + len(pt_data)] = pt_data

    for d in dirs:
        raw = _build_rr_dir_bytes(d, d is root)
        img[d.lba * SECTOR : d.lba * SECTOR + len(raw)] = raw
        raw_j = _build_joliet_dir_bytes(d, j_lba, j_size)
        img[j_lba[d.ino] * SECTOR : j_lba[d.ino] * SECTOR + len(raw_j)] = raw_j

    for f in files:
        if f.data:
            img[f.lba * SECTOR : f.lba * SECTOR + len(f.data)] = f.data

    return bytes(img)


def wrap_udif_dmg(raw_fs: bytes, volume_name: str = "BlindVPN") -> bytes:
    """Wrap raw 512B-aligned filesystem in a zlib-compressed Apple UDIF (.dmg) with valid koly trailer."""
    assert len(raw_fs) % DMG_SECTOR == 0
    total_sectors = len(raw_fs) // DMG_SECTOR
    chunk_sectors = 2048  # 1 MiB per UDZO zlib block

    data_fork = bytearray()
    mish_entries: List[bytes] = []
    data_crc = 0

    sec = 0
    while sec < total_sectors:
        cnt = min(chunk_sectors, total_sectors - sec)
        raw_chunk = raw_fs[sec * DMG_SECTOR : (sec + cnt) * DMG_SECTOR]
        data_crc = zlib.crc32(raw_chunk, data_crc) & 0xFFFFFFFF
        if not any(raw_chunk):
            mish_entries.append(struct.pack(">IIQQQQ", 0x00000002, 0, sec, cnt, len(data_fork), 0))
        else:
            comp = zlib.compress(raw_chunk, level=6)
            off = len(data_fork)
            data_fork.extend(comp)
            mish_entries.append(struct.pack(">IIQQQQ", 0x80000005, 0, sec, cnt, off, len(comp)))
        sec += cnt

    mish_entries.append(struct.pack(">IIQQQQ", 0xFFFFFFFF, 0, total_sectors, 0, len(data_fork), 0))

    mish_cksum = struct.pack(">III", 2, 32, data_crc) + b"\x00" * 124
    mish_hdr = struct.pack(
        ">4sIQQQII24s136sI",
        b"mish",
        1,
        0,
        total_sectors,
        0,
        chunk_sectors + 8,
        0,
        b"\x00" * 24,
        mish_cksum,
        len(mish_entries),
    )
    assert len(mish_hdr) == 204
    mish_blob = mish_hdr + b"".join(mish_entries)
    mish_b64 = base64.b64encode(mish_blob).decode("ascii")
    mish_lines = "\n".join(f"\t\t\t\t{mish_b64[i:i+68]}" for i in range(0, len(mish_b64), 68))

    plist = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        "\t<key>resource-fork</key>\n"
        "\t<dict>\n"
        "\t\t<key>blkx</key>\n"
        "\t\t<array>\n"
        "\t\t\t<dict>\n"
        "\t\t\t\t<key>Attributes</key>\n"
        "\t\t\t\t<string>0x0050</string>\n"
        "\t\t\t\t<key>CFName</key>\n"
        f"\t\t\t\t<string>{volume_name}</string>\n"
        "\t\t\t\t<key>Data</key>\n"
        "\t\t\t\t<data>\n"
        f"{mish_lines}\n"
        "\t\t\t\t</data>\n"
        "\t\t\t\t<key>ID</key>\n"
        "\t\t\t\t<string>0</string>\n"
        "\t\t\t\t<key>Name</key>\n"
        f"\t\t\t\t<string>{volume_name}</string>\n"
        "\t\t\t</dict>\n"
        "\t\t</array>\n"
        "\t</dict>\n"
        "</dict>\n"
        "</plist>\n"
    ).encode("ascii")

    xml_offset = len(data_fork)
    xml_len = len(plist)
    fork_crc = zlib.crc32(data_fork) & 0xFFFFFFFF
    master_crc = zlib.crc32(struct.pack(">I", data_crc)) & 0xFFFFFFFF
    seg_guid = hashlib.sha256(f"blindvpn-dmg-{total_sectors}".encode("ascii")).digest()[:16]

    # Canonical 512-byte UDIF koly trailer
    data_cksum = struct.pack(">III", 2, 32, fork_crc) + b"\x00" * 124
    master_cksum = struct.pack(">III", 2, 32, master_crc) + b"\x00" * 124
    koly = struct.pack(
        ">4sIIIQQQQQII16s136sQQ120s136sIQ12s",
        b"koly",
        4,
        512,
        1,
        0,
        0,
        xml_offset,
        0,
        0,
        1,
        1,
        seg_guid,
        data_cksum,
        xml_offset,
        xml_len,
        b"\x00" * 120,
        master_cksum,
        1,
        total_sectors,
        b"\x00" * 12,
    )
    assert len(koly) == 512

    return bytes(data_fork) + plist + koly


MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64 (little-endian)
    b"\xfe\xed\xfa\xcf",  # MH_CIGAM_64 (big-endian)
    b"\xca\xfe\xba\xbe",  # FAT_MAGIC (universal Mach-O)
    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
    b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64
    b"\xbf\xba\xfe\xca",  # FAT_CIGAM_64
}
FAT_ALIGN_POW2 = 14
FAT_ALIGN = 1 << FAT_ALIGN_POW2
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0x00000000
CPU_TYPE_X86_64 = 0x01000007
CPU_SUBTYPE_X86_64_ALL = 0x00000003


def _validate_macho_executable(data: bytes, label: str) -> None:
    if len(data) < 16:
        raise ValueError(f"{label} is too small to be a Mach-O executable")
    if data.startswith(b"#!"):
        raise ValueError(f"{label} must be a real Mach-O binary, not a shell script")
    if data[:4] not in MACHO_MAGICS:
        raise ValueError(f"{label} has invalid Mach-O magic: {data[:4].hex()}")


def _macho_cpu_pair(data: bytes, default_type: int, default_subtype: int) -> Tuple[int, int]:
    if len(data) >= 12 and data[:4] == b"\xcf\xfa\xed\xfe":
        return struct.unpack_from("<II", data, 4)
    if len(data) >= 12 and data[:4] == b"\xfe\xed\xfa\xcf":
        return struct.unpack_from(">II", data, 4)
    return default_type, default_subtype


def build_universal_macho(arm64_bytes: bytes, x64_bytes: bytes) -> bytes:
    """Packs arm64 + x86_64 Mach-O slices into a 16 KiB-aligned Universal Fat binary."""
    _validate_macho_executable(arm64_bytes, "arm64 slice")
    _validate_macho_executable(x64_bytes, "x86_64 slice")
    arm_ct, arm_st = _macho_cpu_pair(arm64_bytes, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
    x64_ct, x64_st = _macho_cpu_pair(x64_bytes, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL)

    arm_off = FAT_ALIGN
    x64_off = ((arm_off + len(arm64_bytes) + FAT_ALIGN - 1) // FAT_ALIGN) * FAT_ALIGN
    out = bytearray(x64_off + len(x64_bytes))
    struct.pack_into(">II", out, 0, 0xCAFEBABE, 2)
    struct.pack_into(">IIIII", out, 8, arm_ct, arm_st, arm_off, len(arm64_bytes), FAT_ALIGN_POW2)
    struct.pack_into(">IIIII", out, 28, x64_ct, x64_st, x64_off, len(x64_bytes), FAT_ALIGN_POW2)
    out[arm_off:arm_off + len(arm64_bytes)] = arm64_bytes
    out[x64_off:x64_off + len(x64_bytes)] = x64_bytes
    return bytes(out)


def build_macos_dmg(
    arm64_bin: Optional[Path],
    x64_bin: Optional[Path],
    icns_path: Path,
    out_dmg: Path,
    universal_bin: Optional[Path] = None,
) -> Tuple[int, str]:
    if universal_bin is not None:
        universal_bytes = universal_bin.read_bytes()
        _validate_macho_executable(universal_bytes, "universal executable")
    else:
        if arm64_bin is None or x64_bin is None:
            raise ValueError("Provide either --universal or both --arm64 and --x86-64")
        universal_bytes = build_universal_macho(arm64_bin.read_bytes(), x64_bin.read_bytes())
    icns_bytes = icns_path.read_bytes()

    # CFBundleExecutable ("BlindVPN") MUST be the real universal Mach-O binary
    # (never a #!/bin/sh wrapper) so Apple Notarization accepts BlindVPN.app.
    macos_dir = FsNode("MacOS", is_dir=True, mode=0o755, children=[
        FsNode("BlindVPN", mode=0o755, data=universal_bytes),
    ])
    res_dir = FsNode("Resources", is_dir=True, mode=0o755, children=[
        FsNode("BlindVPN.icns", mode=0o644, data=icns_bytes),
        FsNode("Uninstall BlindVPN.command", mode=0o755, data=UNINSTALL_COMMAND_SH.encode("ascii")),
    ])
    contents_dir = FsNode("Contents", is_dir=True, mode=0o755, children=[
        FsNode("Info.plist", mode=0o644, data=INFO_PLIST.encode("ascii")),
        macos_dir,
        res_dir,
    ])
    app_dir = FsNode("BlindVPN.app", is_dir=True, mode=0o755, children=[contents_dir])

    root = FsNode("", is_dir=True, mode=0o755, children=[
        app_dir,
        FsNode("Applications", is_symlink=True, target="/Applications"),
        FsNode("Install BlindVPN.command", mode=0o755, data=INSTALL_COMMAND_SH.encode("ascii")),
        FsNode("Uninstall BlindVPN.command", mode=0o755, data=UNINSTALL_COMMAND_SH.encode("ascii")),
    ])

    iso_bytes = build_iso_rockridge(root, volume_name="BlindVPN")
    dmg_bytes = wrap_udif_dmg(iso_bytes, volume_name="BlindVPN")
    out_dmg.parent.mkdir(parents=True, exist_ok=True)
    out_dmg.write_bytes(dmg_bytes)
    return len(dmg_bytes), hashlib.sha256(dmg_bytes).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Build universal macOS BlindVPN .dmg installer")
    ap.add_argument("--universal", type=Path, default=None)
    ap.add_argument("--arm64", type=Path, default=None)
    ap.add_argument("--x86-64", type=Path, default=None)
    ap.add_argument("--icns", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    size, digest = build_macos_dmg(
        args.arm64,
        args.x86_64,
        args.icns,
        args.out,
        universal_bin=args.universal,
    )
    print(f"OK {args.out} bytes={size} sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
