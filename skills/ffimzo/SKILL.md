---
name: ffimzo
description: >-
  Use the ffimzo Linux CLI for offline authenticated file encryption/decryption
  (AES-256-GCM, XChaCha20-Poly1305, Argon2id), OpenPGP armored text
  encrypt/decrypt, SHA-256/SHA-512/BLAKE3 hashing, CSPRNG password & random-byte
  generation, container inspection, hash-verified file split/merge, verifiable
  append, and best-effort logical shredding.
license: MIT OR Apache-2.0
---

# ffimzo (Linux CLI Skill)

Offline, zero-network Rust file-encryption and privacy CLI (`ffimzo`).

## 1. Locate or Install on Linux

Check if `ffimzo` is on `PATH`:

```sh
which ffimzo && ffimzo --version
```

If missing, build the Linux release binary (requires Rust ≥ 1.89) and install it to `~/.local/bin`:

```sh
git clone https://github.com/Riddim-Warriror/ffimzo.git /tmp/ffimzo
cd /tmp/ffimzo && cargo build --locked --release -p ffimzo-cli
install -Dm755 target/release/ffimzo "$HOME/.local/bin/ffimzo"
```

## 2. Safety & Secret-Handling Rules

- **Never pass passwords or passphrases on the command line** (`ffimzo` intentionally has no `--password` flag). Always use `--password-file <PATH>` or `--passphrase-file <PATH>` on a `chmod 600` temp file, and remove it immediately after the command finishes.
- **Never echo secrets** (passwords, private keys, decrypted sensitive text) into logs or chat transcripts unless the user explicitly asks to see the output.
- **Do not bypass policy guards (`--allow-kdf-cost`, `--allow-low-disk`, `--force`)** on untrusted files without explicit user approval.
- **`shred` is destructive and logical-only** (not guaranteed physical erasure on SSDs/flash). Default to dry-run first and require explicit confirmation before deleting real user files.

## 3. Core Commands

### Encrypt / Decrypt Files (`.ffimzo` container)
```sh
# Write password safely to a 0600 temp file first:
pw=$(mktemp) && chmod 600 "$pw" && printf '%s\n' "$SECRET" > "$pw"

# Encrypt (default: aes256gcm; optional: --cipher xchacha20poly1305)
ffimzo encrypt input.bin -o input.bin.ffimzo --password-file "$pw"

# Decrypt (atomic — writes nothing on wrong password or tamper)
ffimzo decrypt input.bin.ffimzo -o restored.bin --password-file "$pw"

rm -f "$pw"
```

### Inspect Container Header (no password needed)
```sh
ffimzo info input.bin.ffimzo
```

### OpenPGP Armored Text Transform (offline, stdin → stdout)
```sh
# Encrypt plaintext to one or more ASCII-armored public keys
ffimzo pgp encrypt --to-key recipient.asc < message.txt > message.asc

# Decrypt armored message with a secret key (add --passphrase-file if protected)
ffimzo pgp decrypt --key secret.asc < message.asc > plaintext.txt
```

### Hash, Password & Random Bytes
```sh
ffimzo hash --algorithm sha256 file.bin      # sha256 | sha512 | blake3
ffimzo genpass -l 24 --charset alnum-symbols # lower|upper|alpha|alnum|numeric|hex|alnum-symbols|full
ffimzo randbytes -n 32 --encoding hex        # hex | base64 (or raw bytes)
```

### Split / Merge & Verifiable Append
```sh
ffimzo split big.bin --part-size 10M -o ./parts/
ffimzo merge ./parts/big.bin.omsf -o restored.bin

ffimzo append carrier.bin note.txt           # append verifiable record
ffimzo append --list carrier.bin             # verify chain
ffimzo append --extract --original -o orig.bin carrier.bin
```

## 4. Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Structural / I/O error (bad container, truncation, write failure, refuses overwrite without `--force`) |
| `2` | Authentication failure — wrong password/key or tampered data (no output written) |
| `3` | Refused by reader policy (Argon2id KDF cost ceiling or low destination disk space) |
