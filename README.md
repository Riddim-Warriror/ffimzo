<p align="center">
  <img src="assets/icon.png" alt="ffimzo icon" width="140" />
</p>

<h1 align="center">ffimzo</h1>

<p align="center">
  Offline-first, authenticated file encryption, OpenPGP text transform, hashing, password generation, file splitting, and Android privacy utility — written in Rust.
</p>

> **Notice:** Work in progress — not independently audited. Inspired by the 2009 Windows utility *Omziff* (clean-room reimplementation; not affiliated with or file-format compatible with it). Lost passphrases cannot be recovered. Read [DISCLAIMER.md](DISCLAIMER.md) before use. Licensed `MIT OR Apache-2.0`. Zero telemetry, zero network access.

## Screenshots

### Desktop GUI — Dark Mode
![ffimzo desktop GUI in dark mode](assets/screenshots/gui-dark.png)

### Desktop GUI — Light Mode
![ffimzo desktop GUI in light mode](assets/screenshots/gui-light.png)

## Features

### Desktop CLI (`ffimzo`) & GUI (`ffimzo-gui`)
- **Authenticated Encryption (`encrypt` / `decrypt`):** Versioned `.ffimzo` container using **AES-256-GCM** or **XChaCha20-Poly1305** with **Argon2id** KDF and atomic, no-partial-output decryption.
- **OpenPGP Text (`pgp`):** Offline ASCII-armored PGP encrypt/decrypt (interoperates with GnuPG 2.4.x; no network, no key store).
- **Hashing (`hash`):** SHA-256, SHA-512, and BLAKE3.
- **Password & Random Bytes (`genpass`, `randbytes`):** Unbiased OS-CSPRNG password generator with entropy estimation and raw/hex/base64 byte generator.
- **File Split / Merge (`split` / `merge`):** Hash-verified chunked file splitting and reassembly.
- **Verifiable Append (`append`) & Decoy Filler (`decoy`):** Integrity-checked file appending and filler generation (obfuscation, not encryption).
- **Best-Effort Shred (`shred`):** Logical overwrite + unlink on Linux (with NIST SP 800-88 Rev. 2 flash/SSD caveats).

### Android App (`android/`)
- Native Android APK (`arm64-v8a`, Android 8.0+) powered offline by the compiled Rust `ffimzo` engine:
  - **Encrypt / Decrypt** with File In → Out preview, live progress bar, and Share-in / Share-out.
  - **PGP** armored text encrypt/decrypt (supports sharing text/keys directly from other apps).
  - **Photo EXIF Inspector, Editor & Lossless Stripper:** Dynamically reads all standard `ExifInterface` tags (~140+ fields), edits/writes tags (including GPS `lat, lon`), or losslessly strips all metadata before sharing.
  - **Tools:** Hash, Password Generator, Random Bytes, Container Info (`ffimzo info`), File Split, and **True Delete** (deletes via `DocumentsContract.deleteDocument`, bypassing Android Trash).
  - **Privacy Hardening:** `FLAG_SECURE` screenshot/recents lock, 45s auto-clear clipboard, and optional Biometric/PIN app lock.
  - **Debloater:** Curated UAD-ng Recommended safe list with reversible root (`su`) remove/restore or ADB command export.

## Build & Run

**Requirements:** Rust ≥ 1.89 (`rust-version = "1.89"`).

```sh
# Build CLI + Desktop GUI in release mode
cargo build --locked --workspace --release

# CLI examples
./target/release/ffimzo --help
./target/release/ffimzo encrypt ./secret.bin -o ./secret.ffimzo --password-file ./pw
./target/release/ffimzo decrypt ./secret.ffimzo -o ./secret.out --password-file ./pw
./target/release/ffimzo hash --algorithm blake3 ./file.bin
./target/release/ffimzo genpass -l 24
./target/release/ffimzo pgp encrypt --to-key ./recipient.asc < msg.txt

# Desktop GUI (Linux)
./target/release/ffimzo-gui
```

### Build Android APK

```sh
# 1. Cross-compile static ARM64 Rust engine
rustup target add aarch64-unknown-linux-musl
CARGO_FEATURE_NO_NEON=1 RUSTFLAGS="-C target-feature=+crt-static -C linker=rust-lld -C linker-flavor=ld.lld" \
  cargo build --release --target aarch64-unknown-linux-musl -p ffimzo-cli

# 2. Build & sign APK (requires JDK 17 + Android SDK 34 / build-tools 34.0.0)
./android/build_apk.sh
```

### Agent Skill

An agent skill for using the `ffimzo` Linux CLI is included at [`skills/ffimzo/SKILL.md`](skills/ffimzo/SKILL.md) (compatible with Antigravity, Hermes, Claude Code, Codex, and other `SKILL.md` harnesses).

### Verification

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Crate workspace structure and dependency direction
- [SECURITY.md](SECURITY.md) — Threat model, KDF/memory ceilings, and guarantees
- [docs/ACTION-CONTRACTS.md](docs/ACTION-CONTRACTS.md) — Complete CLI and GUI action contract table
- [docs/DEFINITION_OF_DONE.md](docs/DEFINITION_OF_DONE.md) — Verification matrix and current limitations
- [docs/security/03_file_format_v1.md](docs/security/03_file_format_v1.md) — Container wire format specification

## Licence

Licensed under `MIT OR Apache-2.0`. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
