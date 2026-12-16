<p align="center">
  <a href="https://blindvpn.io/">
    <img src="docs/banner.svg" alt="BlindVPN Client -- A blindlabs.ai product -- Privacy that makes your internet better" width="100%">
  </a>
</p>

<p align="center">
  <strong>A <a href="https://blindlabs.ai/">blindlabs.ai</a> product.</strong> Standalone, zero-dependency Layer-3 VPN client in pure Rust.<br>
  <a href="https://blindvpn.io/">Website &amp; Downloads</a> &middot;
  <a href="https://github.com/blindlabs-ai/blindvpn-client/releases/latest">GitHub Releases &amp; Android APK</a> &middot;
  <a href="https://blindvpn.io/downloads/SHA256SUMS">Verified SHA256SUMS</a> &middot;
  <a href="https://blindvpn.io/guides/">Guides</a> &middot;
  <a href="https://blindvpn.io/earn">Earn 30%</a> &middot;
  <a href="https://blindvpn.io/support">Support</a>
</p>

---

## Privacy That Makes Your Internet Better

Privacy should not slow you down, show you ads, or lock you into an auto-renewing bill.

- **No ads. No data caps. No auto-renew:** Ads and trackers are blocked at the network edge (`10.66.0.1` OISD DNS) across every browser and app with zero browser extensions, zero monthly data limits, and zero surprise rebills.
- **Quiet native app (`5.8 MB` RAM, `0.0%` idle CPU in lab baseline):** A single `< 4 MB` native binary with **zero external Rust crates** (`[dependencies]` is empty) replacing bloated `185 MB` Electron browser shells.
- **Smoother calls and games under load:** Interactive traffic skips ahead of bulk downloads (`162 ms` loaded Wi-Fi vs `732 ms` bufferbloat in lab testing), backed by safe Linux `IFF_VNET_HDR` TUN GSO/GRO offload, `64`-slot `recvmmsg`/`sendmmsg` batching, and automatic reconnect after laptop sleep/wake.
- **Honest pricing & 30-day 1-click refund:** `$1/mo` (`$12` for a full year by card or `$9` with crypto, plus optional 2-year `$22`/`$16` and 3-year `$30`/`$22` prepaid passes) across **5 concurrent devices** (Linux, Windows, macOS, Android; iOS in App Store review). Never auto-renews. Try it on your own Wi-Fi for 30 days -- if you do not love it, click once for a full refund (cards and Lightning settle automatically; exchange-originated crypto refunds support custom same-chain wallets with your 16-digit Account Number).
- **3-Tier Partner & Free-Year Program ([blindvpn.io/earn](https://blindvpn.io/earn)):** Share your link to earn **30% direct (T1), 15% (T2), and 5% (T3)** across 12 payout rails, plus every friend gets **30 extra days free** and every **3 direct annual referrals** stack **+1 free year** automatically on your pass. Onboarded partners receive a daylight PDF onboarding kit with 1-click 7-day SSO access and automatic MLM upline linking on bundled giveaway passes.
- **Honest speed promise:** No VPN can beat your ISP or physics -- actual speed depends on your ISP, Wi-Fi, and distance to the nearest of our **5 live global hubs** (New York, Chicago, Frankfurt, Sao Paulo, Singapore). Encrypted HTTPS traffic is never altered (`1.00x`).

<p align="center">
  <a href="https://blindvpn.io/">
    <img src="docs/website-preview.png" alt="BlindVPN Website Preview (https://blindvpn.io/)" width="88%">
  </a>
</p>

---

## Seamless Install (Zero Dependencies)

Native installers are available on [blindvpn.io](https://blindvpn.io/#downloadsDrawer) (Authenticode-signed `BlindVPN-Setup-x86_64.exe` for Windows, universal `BlindVPN-macOS.dmg` for Apple Silicon & Intel, native Linux installers for `x86_64` & `ARM64`, and direct Android `.apk`).

Every script installer verifies SHA-256 checksums fail-closed across redundant release mirrors (`blindvpn.io` -> `blindvpn.lol` -> GitHub Releases), supports zero-dependency local builds (`--from-source` / `-FromSource`), runs `blindvpn selftest`, configures daily SHA-256 auto-updates, and installs a **100% offline uninstaller**.

### Windows 11/10 (`x86_64`)

Download the Authenticode-signed native GUI installer **`BlindVPN-Setup-x86_64.exe`** from [blindvpn.io](https://blindvpn.io/#downloadsDrawer) (or [GitHub Releases](https://github.com/blindlabs-ai/blindvpn-client/releases/latest)), or install via built-in PowerShell:

```powershell
# Install (one-click UAC elevation for Wintun L3 TUN + 10.66.0.1 DNS + Start Menu & Add/Remove Programs)
irm https://raw.githubusercontent.com/blindlabs-ai/blindvpn-client/main/desktop/windows/install_blindvpn_windows.ps1 | iex

# Local zero-dependency source install
.\desktop\windows\install_blindvpn_windows.ps1 -FromSource

# Uninstall anytime (or via Windows Settings -> Installed Apps -> BlindVPN)
.\desktop\windows\uninstall_blindvpn_windows.ps1
```

### macOS (Apple Silicon `arm64` & Intel `x86_64`, native `.app`)

Download universal **`BlindVPN-macOS.dmg`** from [blindvpn.io](https://blindvpn.io/#downloadsDrawer), or install via Terminal:

```sh
# Install (pure POSIX /bin/sh; compatible with /bin/sh, bash 3.2, zsh)
curl -fsSL https://raw.githubusercontent.com/blindlabs-ai/blindvpn-client/main/desktop/macos/install_blindvpn_macos.sh | sh

# Local zero-dependency source install
./desktop/macos/install_blindvpn_macos.sh --from-source

# Uninstall anytime (100% offline)
~/.local/bin/blindvpn-uninstall
```

### Linux (`x86_64` & `aarch64`, static `musl` binary)

```sh
# Install (downloads SHA-256 verified binary, or pass --from-source inside this repo)
curl -fsSL https://raw.githubusercontent.com/blindlabs-ai/blindvpn-client/main/desktop/linux/install_blindvpn_linux.sh | sh

# Local zero-dependency source install
./desktop/linux/install_blindvpn_linux.sh --from-source

# Uninstall anytime (100% offline)
~/.local/bin/blindvpn-uninstall
```

---

## Security Architecture

<p align="center">
  <img src="docs/architecture.svg" alt="BlindVPN Client Architecture" width="100%">
</p>

- **`0` External Dependencies:** Every cryptographic primitive (RFC 8439 ChaCha20-Poly1305 with AVX2/NEON acceleration, RFC 7748 X25519, SHA-256, HKDF-SHA256, PQ-hybrid handshake), wire framing, replay protection, kill-switch policy, TUN GSO/GRO offload, and native desktop GUI is auditable in-tree Rust (`std` only).
- **`#![forbid(unsafe_code)]` Core:** [src/lib.rs](src/lib.rs) enforces `#![forbid(unsafe_code)]` across the entire library crate. Minimal OS TUN/GUI FFI and SIMD intrinsics are isolated strictly inside [src/os/native_os/](src/os/native_os).
- **Verified Self-Updates:** [src/ui/self_update.rs](src/ui/self_update.rs) checks SHA-256 digests against `https://blindvpn.io/downloads/SHA256SUMS` (and redundant mirrors over strict HTTPS) before atomic replacement.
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
| `src/ui/` | Native frameless desktop GUI, canvas renderer, SHA-256 self-updater |
| `src/bin/blindvpn.rs` | Standalone client CLI (`desktop`, `l3-connect`, `connect`, `selftest`, `update`) |
| `desktop/{linux,macos,windows}/` | Zero-dependency native installers, auto-updaters, and 100% offline uninstallers |
| `.github/workflows/` | Zero-dependency offline CI, multi-platform static/native release builds, Windows Azure Artifact Signing & macOS signing/notarization |

---

## License

Licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)**. See [LICENSE](LICENSE) for full terms.

---

## Links, Guides & Ecosystem

- **Official Website & Downloads:** [https://blindvpn.io/](https://blindvpn.io/)
- **Guides & Comparisons:** [https://blindvpn.io/guides/](https://blindvpn.io/guides/)
  - Platforms: [Linux VPN](https://blindvpn.io/guides/linux-vpn/) | [Android VPN](https://blindvpn.io/guides/android-vpn/) | [Windows VPN](https://blindvpn.io/guides/windows-vpn/) | [macOS VPN](https://blindvpn.io/guides/macos-vpn/)
  - Comparisons & Deep Dives: [BlindVPN vs Mullvad](https://blindvpn.io/guides/mullvad-alternative/) | [BlindVPN vs NordVPN & ProtonVPN](https://blindvpn.io/guides/nordvpn-protonvpn-alternative/) | [Post-Quantum VPN](https://blindvpn.io/guides/post-quantum-vpn/) | [Gaming Low-Ping VPN](https://blindvpn.io/guides/gaming-low-ping-vpn/) | [Anonymous Crypto VPN](https://blindvpn.io/guides/anonymous-crypto-vpn/) | [Prepaid VPN](https://blindvpn.io/guides/cheap-prepaid-vpn/)
- **Earn 30% / 15% / 5% Partner Portal:** [https://blindvpn.io/earn](https://blindvpn.io/earn)
- **Support, Chat & 1-Click Refunds:** [BlindLabs Chat](https://blindlabs.ai/chat/) | `support@blindlabs.ai` | [Support & Refunds](https://blindvpn.io/support) | [Privacy & Refund Policy](https://blindvpn.io/privacy.html) | [Terms](https://blindvpn.io/terms.html)
- **A blindlabs.ai Product:** [https://blindlabs.ai/](https://blindlabs.ai/)
