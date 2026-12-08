#!/usr/bin/env python3
"""Independent cross-implementation check of the OMZIFF v1 container.

The orchestrator uses this to prove the Rust implementation interoperates with a
*different* crypto stack: it parses a container produced by the `ffimzo` CLI,
re-derives the key with an independent Argon2id implementation, decrypts every
chunk with Python's `cryptography` (OpenSSL), and validates the whole-file final
tag — then compares the plaintext to the original file byte for byte.

Two cipher paths are covered, selected from the container's authenticated
`cipher_id`:

* `cipher_id == 1` — **AES-256-GCM** via OpenSSL `AESGCM`.
* `cipher_id == 2` — **XChaCha20-Poly1305**. OpenSSL's `cryptography` binding
  exposes only the 96-bit-nonce ChaCha20-Poly1305, so this script implements the
  XChaCha20 *nonce extension* itself (HChaCha20, 30 lines, per
  draft-irtf-cfrg-xchacha-03 §2.2) and validates it against the draft's own
  Appendix A.2 test vector on every run — then delegates the AEAD itself to
  OpenSSL's `ChaCha20Poly1305` with the derived subkey and the 4-zero-prefixed
  96-bit nonce. No AEAD cipher is implemented here; only the keyed nonce
  extension, and it is checked against the specification vector.

Neither path is the Rust implementation under test: the Argon2id KDF comes from a
different library (OpenSSL, not RustCrypto), the AEAD from OpenSSL, and the
framing is re-implemented from docs/security/03_file_format_v1.md.

Usage (run from the project root; PYTHONPATH must NOT be inherited from the
agent runtime, or Python resolves `cryptography`/`argon2` from the wrong venv):

    env -u PYTHONPATH .venv/bin/python scripts/interop_check_python.py <container> <original> <password-file>

Exit code 0 = the independent implementation reproduced the plaintext exactly
and consumed the container precisely (header + chunks + final tag, no slack).
"""
from __future__ import annotations

import hashlib
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

AAD_CHUNK = b"omziff/v1/chunk"
AAD_FINAL = b"omziff/v1/final"
FINAL_COUNTER = 0xFFFFFFFFFFFFFFFF

_M32 = 0xFFFFFFFF


# --- HChaCha20 (draft-irtf-cfrg-xchacha-03 §2.2) ---------------------------
def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


def _qr(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & _M32
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _M32
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotl(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """HChaCha20: 32-byte key + 16-byte nonce -> 32-byte subkey."""
    assert len(key) == 32 and len(nonce16) == 16, "HChaCha20 input sizes"
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    st += list(struct.unpack("<8I", key))
    st += list(struct.unpack("<4I", nonce16))
    for _ in range(10):  # 20 rounds
        _qr(st, 0, 4, 8, 12)
        _qr(st, 1, 5, 9, 13)
        _qr(st, 2, 6, 10, 14)
        _qr(st, 3, 7, 11, 15)
        _qr(st, 0, 5, 10, 15)
        _qr(st, 1, 6, 11, 12)
        _qr(st, 2, 7, 8, 13)
        _qr(st, 3, 4, 9, 14)
    # Output words 0..3 and 12..15 (no feed-forward), little-endian.
    return struct.pack("<8I", *(st[0:4] + st[12:16]))


def _selftest_hchacha20() -> None:
    """Validate hchacha20 against draft-irtf-cfrg-xchacha-03 Appendix A.2."""
    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    )
    nonce = bytes.fromhex("000000090000004a0000000031415927")
    expected = "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    got = hchacha20(key, nonce).hex()
    if got != expected:
        raise SystemExit(f"FAIL: HChaCha20 self-test mismatch\n  got {got}\n  exp {expected}")


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__)
        return 2
    container_path, original_path, pw_path = argv[1], argv[2], argv[3]
    raw = open(container_path, "rb").read()
    orig = open(original_path, "rb").read()

    if raw[:6] != b"OMZIFF":
        print("FAIL: magic is not OMZIFF")
        return 1

    (version,) = struct.unpack_from("<H", raw, 6)
    cipher_id, kdf_id = raw[8], raw[9]
    m_cost, t_cost, p_cost = struct.unpack_from("<III", raw, 10)
    salt_len = raw[22]
    salt = raw[23:23 + salt_len]
    nonce_off = 23 + salt_len
    nonce_len = raw[nonce_off]
    base_nonce = raw[nonce_off + 1:nonce_off + 1 + nonce_len]
    off = nonce_off + 1 + nonce_len
    (chunk_size,) = struct.unpack_from("<I", raw, off)
    (plaintext_len,) = struct.unpack_from("<Q", raw, off + 4)
    header_len = off + 12
    header = raw[:header_len]

    print(f"container: v{version} cipher_id={cipher_id} kdf_id={kdf_id} "
          f"m={m_cost}KiB t={t_cost} p={p_cost} nonce_len={nonce_len} "
          f"chunk={chunk_size} plaintext_len={plaintext_len} header_len={header_len}")
    if version != 1 or kdf_id != 1:
        print("FAIL: unexpected version or KDF id")
        return 1
    if nonce_len != (12 if cipher_id == 1 else 24):
        print(f"FAIL: nonce_len {nonce_len} inconsistent with cipher_id {cipher_id}")
        return 1

    password = open(pw_path, "rb").read().rstrip(b"\n")
    key = Argon2id(salt=salt, length=32, iterations=t_cost, lanes=p_cost,
                   memory_cost=m_cost).derive(password)
    print("key (independent argon2id): derived (key bytes intentionally not logged)")

    # Select the independent decrypt path for this cipher.
    if cipher_id == 1:
        mode = "AES-256-GCM (OpenSSL AESGCM)"
        aead = AESGCM(key)

        def dec(nonce: bytes, ct: bytes, aad: bytes) -> bytes:
            return aead.decrypt(nonce, ct, aad)
    elif cipher_id == 2:
        mode = "XChaCha20-Poly1305 (HChaCha20 inline, AEAD = OpenSSL ChaCha20Poly1305)"

        def dec(nonce: bytes, ct: bytes, aad: bytes) -> bytes:
            assert len(nonce) == 24, "XChaCha nonce is 24 bytes"
            subkey = hchacha20(key, nonce[:16])
            subnonce = b"\x00\x00\x00\x00" + nonce[16:24]
            return ChaCha20Poly1305(subkey).decrypt(subnonce, ct, aad)
    else:
        print(f"FAIL: unknown cipher_id {cipher_id}")
        return 1
    print("cipher path:", mode)

    chunk_aad = AAD_CHUNK + header

    n_chunks = (plaintext_len + chunk_size - 1) // chunk_size if plaintext_len else 0
    pos, out, cts = header_len, b"", []
    for i in range(n_chunks):
        want = min(chunk_size, plaintext_len - len(out))
        ct = raw[pos:pos + want + 16]          # ciphertext || 16-byte tag
        pos += want + 16
        cts.append(ct)
        nonce = base_nonce[:-8] + struct.pack(">Q", i)
        out += dec(nonce, ct, chunk_aad)

    final_tag = raw[pos:pos + 16]
    pos += 16
    final_aad = AAD_FINAL + header + hashlib.sha256(b"".join(cts)).digest()
    dec(base_nonce[:-8] + struct.pack(">Q", FINAL_COUNTER), final_tag, final_aad)

    print(f"chunks decrypted: {n_chunks}")
    print(f"bytes consumed: {pos} of {len(raw)} -> {'exact' if pos == len(raw) else 'MISMATCH'}")
    ok = out == orig and pos == len(raw)
    print(f"plaintext match: {out == orig} ({len(out)} bytes)")
    print("\nVERDICT:", "INTEROP PASS" if ok else "INTEROP FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    _selftest_hchacha20()
    sys.exit(main(sys.argv))
