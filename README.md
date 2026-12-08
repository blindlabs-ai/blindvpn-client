<p align="center">
  <a href="https://blindvpn.lol/">
    <img src="docs/banner.svg" alt="BlindVPN Client -- Privacy that makes your internet better" width="100%">
  </a>
</p>

<p align="center">
  <strong>Standalone, zero-dependency, post-quantum Layer-3 VPN client in Rust.</strong><br>
  <a href="https://blindvpn.lol/">Website &amp; Downloads</a> &middot;
  <a href="https://github.com/blindlabs-ai/blindvpn-client/releases/latest">Android APK (Direct Install)</a> &middot;
  <a href="https://blindvpn.lol/downloads/SHA256SUMS">Verified SHA256SUMS</a> &middot;
  <a href="#build-from-source">Build From Source</a> &middot;
  <a href="#security-architecture">Security</a>
</p>

---

## Privacy That Makes Your Internet Better

Other VPNs add layers between you and the web -- heavy `185 MB` Electron apps, congested queues, and slow userspace hops. **BlindVPN removes them:**

- **Smooth calls & games under load:** Interactive traffic skips ahead of bulk transfers instead of stalling behind downloads (`4.5x` lower lag under load).
- **Zero speed tax:** Keeps `90%+` of raw line speed with zero dropped packets and automatic reconnect on laptop sleep/wake.
- **No ads or trackers:** Blocked at the network edge across every browser and app with zero browser extensions.
- **Invisible footprint:** Single `< 3 MB` native binary (`~6 MB` RAM, `0%` idle CPU) with **zero external Rust crates** (`[dependencies]` is empty).

<p align="center">
  <a href="https://blindvpn.lol/">
    <img src="docs/website-preview.png" alt="BlindVPN Website Preview (https://blindvpn.lol/)" width="88%">
  </a>
</p>

---

## Architecture

<p align="center">
  <img src="docs/architecture.svg" alt="BlindVPN Client Architecture" width="100%">
</p>

### Security Guarantees

- **`0` External Dependencies:** Every cryptographic primitive (RFC 8439 ChaCha20-Poly1305 with AVX2/NEON acceleration, RFC 7748 X25519, SHA-256, HKDF-SHA256, PQ-hybrid handshake), wire framing, replay protection, kill-switch policy, and native desktop GUI is auditable in-tree Rust (`std` only).
- **`#![forbid(unsafe_code)]` Core:** [src/lib.rs](src/lib.rs) enforces `#![forbid(unsafe_code)]` across the entire library crate. Minimal OS TUN/GUI FFI and SIMD intrinsics are isolated strictly inside [src/native_os/](src/native_os).
- **Verified Self-Updates:** [src/self_update.rs](src/self_update.rs) checks SHA-256 digests against `https://blindvpn.lol/downloads/SHA256SUMS` before atomic replacement.
- **Honest Networking:** Encrypted HTTPS/QUIC payloads pass through untouched (`1.00x`).

---

## Build From Source

Requires only stable Rust (`rustup`). No C libraries, no `crates.io` downloads, and no Node/Electron runtime required:

```bash
git clone https://github.com/blindlabs-ai/blindvpn-client.git
cd blindvpn-client
cargo test --release
cargo build --release --bin blindvpn
./target/release/blindvpn selftest
```

### Run the Native Desktop App

```bash
./target/release/blindvpn desktop
```

### Connect via CLI (Layer-3 TUN)

```bash
sudo ./target/release/blindvpn l3-connect --pass bp1_...
```

---

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `src/chacha_poly.rs`, `poly1305.rs`, `x25519_kdf.rs`, `sha256_hkdf.rs`, `handshake.rs` | RFC 8439 AEAD, RFC 7748 X25519, HKDF-SHA256, and PQ-hybrid handshake |
| `src/vpn_l3_proto.rs`, `vpn_l3_client.rs`, `boundary_fsm.rs`, `l3_erasure_fec.rs` | `BVPN0001` L3 UDP tunnel, roaming, and OS sleep/wake auto-rehandshake |
| `src/leak_killswitch.rs`, `os_drivers.rs`, `vpn_l3_macos.rs`, `vpn_l3_windows.rs` | Kill-switch enforcement and platform route/DNS lifecycle |
| `src/maat_native_canvas.rs`, `maat_native_ui.rs`, `maat_native_x11.rs`, `src/native_os/` | Native frameless desktop GUI (Linux X11, macOS AppKit Retina, Windows Win32) & TUN drivers |
| `src/bin/blindvpn.rs` | Standalone client CLI (`desktop`, `l3-connect`, `connect`, `selftest`, `update`) |
| `desktop/` | Native platform installer scripts & vector app icon |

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
