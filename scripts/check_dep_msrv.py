#!/usr/bin/env python3
"""Print `rust_version` (MSRV) for candidate crate versions from crates.io.

Read-only network probe originally used for the Debian 1.85.1 compatibility pins.
The workspace now requires >=1.89 and is verified on 1.99.1. This is a historical
candidate list, not a build gate or a recommendation to downgrade. No state written.
"""
import json
import sys
import urllib.request

UA = "ffimzo-msrv-check (analysis; contact: local)"

# (crate, [versions to report])
TARGETS = [
    ("aes-gcm", ["0.11.1", "0.11.0", "0.10.3"]),
    ("aes", ["0.9.4", "0.9.0", "0.8.4"]),
    ("ctutils", ["0.4.8", "0.4.0"]),
    ("chacha20poly1305", ["0.11.0", "0.10.1"]),
    ("aead", ["0.6.1", "0.5.2"]),
    ("argon2", ["0.6.0", "0.5.3"]),
    ("getrandom", ["0.4.3", "0.3.3", "0.2.16"]),
    ("sha2", ["0.11.1", "0.10.9"]),
    ("blake3", ["1.8.7", "1.5.5"]),
    ("zeroize", ["1.9.1", "1.8.2"]),
    ("subtle", ["2.6.1"]),
    ("hybrid-array", ["0.4.15", "0.2.1"]),
    ("crypto-common", ["0.2.2", "0.1.6"]),
    ("digest", ["0.11.3", "0.10.7"]),
    ("tempfile", ["3.27.0", "3.14.0"]),
    ("clap", ["4.6.7", "4.5.20"]),
    ("rpassword", ["7.5.4", "7.3.1"]),
    ("thiserror", ["2.0.21", "1.0.69"]),
    ("anyhow", ["1.0.104", "1.0.95"]),
    ("ghash", ["0.6.0", "0.5.1"]),
    ("polyval", ["0.7.0", "0.6.2"]),
    ("universal-hash", ["0.6.1", "0.5.1"]),
    ("password-hash", ["0.6.1", "0.5.0"]),
    ("base64ct", ["1.8.3", "1.6.0"]),
]


def fetch(name):
    url = f"https://crates.io/api/v1/crates/{name}"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main():
    for name, versions in TARGETS:
        try:
            data = fetch(name)
        except Exception as e:  # noqa: BLE001
            print(f"{name}: ERROR {e}")
            continue
        byver = {v["num"]: v for v in data.get("versions", [])}
        for ver in versions:
            v = byver.get(ver)
            if v is None:
                print(f"{name} {ver}: <not found>")
                continue
            print(
                f"{name:20s} {ver:10s} rust_version={v.get('rust_version')} "
                f"edition={v.get('edition')} yanked={v.get('yanked')}"
            )


if __name__ == "__main__":
    sys.exit(main())
