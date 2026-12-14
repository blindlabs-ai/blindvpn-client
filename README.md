<p align="center">
  <a href="https://blindvpn.lol/">
    <img src="docs/banner.svg" alt="BlindVPN Client -- Privacy that makes your internet better" width="100%">
  </a>
</p>

<p align="center">
  <strong>Standalone, zero-dependency, post-quantum Layer-3 VPN client in Rust.</strong><br>
  <a href="https://blindvpn.lol/">Website &amp; Downloads</a> &middot;
  <a href="https://github.com/blindlabs-ai/blindvpn-client/releases/latest">GitHub Releases &amp; Android APK</a> &middot;
  <a href="https://blindvpn.lol/downloads/SHA256SUMS">Verified SHA256SUMS</a> &middot;
  <a href="#seamless-install-zero-dependencies">Install</a> &middot;
  <a href="#build-from-source">Build From Source</a> &middot;
  <a href="#security-architecture">Security</a>
</p>

---

## Privacy That Makes Your Internet Better

Other VPNs add layers between you and the web -- heavy `185 MB` Electron apps, congested queues, and slow userspace hops. **BlindVPN removes them:**

- **Smooth calls & games under load:** Interactive traffic skips ahead of bulk transfers instead of stalling behind downloads (`4.5x` lower lag under load).
- **Zero speed tax:** Safe Linux `IFF_VNET_HDR` TUN GSO/GRO offload, `64`-slot `recvmmsg`/`sendmmsg` batching, zero-copy uncontended uplink fast path, high-BDP pacing (`2 MiB` / `25 ms`), and automatic reconnect on laptop sleep/wake.
- **No ads or trackers:** Blocked at the network edge (`10.66.0.1` OISD DNS) across every browser and app with zero browser extensions.
- **Invisible footprint:** Single `< 4 MB` native binary (`~6 MB` RAM, `0%` idle CPU) with **zero external Rust crates** (`[dependencies]` is empty).

<p align="center">
  <a href="https://blindvpn.lol/">
    <img src="docs/website-preview.png" alt="BlindVPN Website Preview (https://blindvpn.lol/)" width="88%">
  </a>
</p>

---

## Seamless Install (Zero Dependencies)

Every installer verifies SHA-256 checksums fail-closed across redundant release mirrors (`blindvpn.lol` -> GitHub Releases), falls back automatically to a zero-dependency local `cargo build --release --offline` inside a cloned repo (`--from-source` / `-FromSource`), runs `blindvpn selftest`, configures daily SHA-256 auto-updates, and installs a **100% offline uninstaller**.

### Linux (`x86_64` & `aarch64`, static `musl` binary)

```sh
# Install (downloads SHA-256 verified binary, or pass --from-source inside this repo)
curl -fsSL https://raw.githubusercontent.com/blindlabs-ai/blindvpn-client/main/desktop/linux/install_blindvpn_linux.sh | sh

# Local zero-dependency source install
./desktop/linux/install_blindvpn_linux.sh --from-source

# Uninstall anytime (100% offline)
~/.local/bin/blindvpn-uninstall
```

### macOS (Apple Silicon `arm64` & Intel `x86_64`, native `.app`)

```sh
# Install (pure POSIX /bin/sh; compatible with /bin/sh, bash 3.2, zsh)
curl -fsSL https://raw.githubusercontent.com/blindlabs-ai/blindvpn-client/main/desktop/macos/install_blindvpn_macos.sh | sh

# Local zero-dependency source install
./desktop/macos/install_blindvpn_macos.sh --from-source

# Uninstall anytime (100% offline)
~/.local/bin/blindvpn-uninstall
```

### Windows 11/10 (`x86_64`, built-in PowerShell)

```powershell
# Install (one-click UAC elevation for Wintun L3 TUN + 10.66.0.1 DNS + Start Menu & Add/Remove Programs)
irm https://raw.githubusercontent.com/blindlabs-ai/blindvpn-client/main/desktop/windows/install_blindvpn_windows.ps1 | iex

# Local zero-dependency source install
.\desktop\windows\install_blindvpn_windows.ps1 -FromSource

# Uninstall anytime (or via Windows Settings -> Installed Apps -> BlindVPN)
.\desktop\windows\uninstall_blindvpn_windows.ps1
```

---

## Security Architecture

<p align="center">
  <img src="docs/architecture.svg" alt="BlindVPN Client Architecture" width="100%">
</p>

- **`0` External Dependencies:** Every cryptographic primitive (RFC 8439 ChaCha20-Poly1305 with AVX2/NEON acceleration, RFC 7748 X25519, SHA-256, HKDF-SHA256, PQ-hybrid handshake), wire framing, replay protection, kill-switch policy, TUN GSO/GRO offload, and native desktop GUI is auditable in-tree Rust (`std` only).
- **`#![forbid(unsafe_code)]` Core:** [src/lib.rs](src/lib.rs) enforces `#![forbid(unsafe_code)]` across the entire library crate. Minimal OS TUN/GUI FFI and SIMD intrinsics are isolated strictly inside [src/os/native_os/](src/os/native_os).
- **Verified Self-Updates:** [src/ui/self_update.rs](src/ui/self_update.rs) checks SHA-256 digests against `https://blindvpn.lol/downloads/SHA256SUMS` (and GitHub Releases mirrors over strict HTTPS) before atomic replacement.
- **Honest Networking:** Encrypted HTTPS/QUIC payloads pass through untouched (`1.00x`).

---

## Build From Source

Requires only stable Rust (`rustup`). Zero `crates.io` downloads, zero C libraries, and zero Node/Electron runtime:

```sh
git clone https://github.com/blindlabs-ai/blindvpn-client.git
cd blindvpn-client
cargo test --release --offline
cargo build --release --offline --bin blindvpn
./target/release/blindvpn selftest
```

### Run the Native Desktop App

```sh
./target/release/blindvpn desktop
```

### Connect via CLI (Layer-3 TUN)

```sh
sudo ./target/release/blindvpn l3-connect --pass bp1_...
```

---

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `src/crypto/` | RFC 8439 ChaCha20-Poly1305, RFC 7748 X25519, SHA-256/HKDF-SHA256, PQ-hybrid handshake, wire packets |
| `src/transport/` | `BVPN0001` L3 UDP tunnel (`L3PacketIo`), boundary FSM, DRR/CoDel flow pacer, erasure FEC, DNS turbo |
| `src/os/vpn_l3_client/` | L3 client session (`direct_mode` + GRO batching), Linux/macOS/Windows route/DNS/qdisc runner |
| `src/os/native_os/` | Safe Linux TUN GSO+GRO (`tun_gso_gro.rs`), `recvmmsg`/`sendmmsg` (`64`-slot), macOS `utun`, Windows `Wintun`, native GUI FFI |
| `src/ui/` | Native frameless desktop GUI (`maat_native_ui`), canvas renderer, SHA-256 self-updater |
| `src/bin/blindvpn.rs` | Standalone client CLI (`desktop`, `l3-connect`, `connect`, `selftest`, `update`) |
| `desktop/{linux,macos,windows}/` | Zero-dependency native installers, auto-updaters, and 100% offline uninstallers |
| `.github/workflows/` | Zero-dependency offline CI, multi-platform static/native release builds, macOS signing/notarization |

---

## License

Licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**. See [LICENSE](LICENSE) for full terms.

---

## Live Guides, Benchmarks & Ecosystem

- **Official Website & Downloads:** [https://blindvpn.lol/](https://blindvpn.lol/)
- **Guides & Benchmarks Hub:** [https://blindvpn.lol/guides/](https://blindvpn.lol/guides/)
  - Platforms: [Linux VPN](https://blindvpn.lol/guides/linux-vpn/) | [Android VPN](https://blindvpn.lol/guides/android-vpn/) | [Windows VPN](https://blindvpn.lol/guides/windows-vpn/) | [macOS VPN](https://blindvpn.lol/guides/macos-vpn/)
  - Technical & Comparisons: [Post-Quantum VPN](https://blindvpn.lol/guides/post-quantum-vpn/) | [Gaming Low-Ping VPN](https://blindvpn.lol/guides/gaming-low-ping-vpn/) | [BlindVPN vs Mullvad](https://blindvpn.lol/guides/mullvad-alternative/) | [BlindVPN vs NordVPN & ProtonVPN](https://blindvpn.lol/guides/nordvpn-protonvpn-alternative/) | [Anonymous Crypto VPN](https://blindvpn.lol/guides/anonymous-crypto-vpn/) | [Prepaid $9/yr VPN](https://blindvpn.lol/guides/cheap-prepaid-vpn/)
- **In-Browser WASM Verification Lab:** [https://blindvpn.lol/lab](https://blindvpn.lol/lab)
- **30% Partner Portal:** [https://blindvpn.lol/earn](https://blindvpn.lol/earn)
- **Built by Blind Labs:** [https://blindlabs.ai/](https://blindlabs.ai/) | [Drop-In Encrypted Engine](https://blindlabs.ai/dropin/) | [Managed Hosting](https://blindlabs.ai/host/)
