#!/usr/bin/env python3
"""Query crates.io for candidate dependency versions (Phase 5 dependency decisions).

Read-only network probe. Prints crate, max_stable_version, newest version, and the
two most recent stable releases with their dates. Writes no project state.
"""
import json
import sys
import urllib.request

CRATES = [
    # AEAD ciphers
    "aes-gcm",
    "chacha20poly1305",
    "aead",
    "aes",
    # KDF
    "argon2",
    # RNG
    "rand",
    "rand_core",
    "getrandom",
    # zeroization / constant-time / secrets
    "zeroize",
    "subtle",
    "secrecy",
    # hashes
    "sha2",
    "blake3",
    # errors / CLI / io
    "anyhow",
    "thiserror",
    "clap",
    "rpassword",
    "tempfile",
    "zeroize_derive",
    # dev
    "hex",
    "proptest",
]

UA = "ffimzo-dep-check (analysis; contact: local)"


def fetch(name):
    url = f"https://crates.io/api/v1/crates/{name}"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main():
    rows = []
    for name in CRATES:
        try:
            data = fetch(name)
        except Exception as e:  # noqa: BLE001
            print(f"{name:20s} ERROR {e}")
            continue
        c = data["crate"]
        versions = data.get("versions", [])
        stable = [
            v for v in versions
            if not v.get("yanked") and v.get("num", "").find("-") == -1
        ]
        stable.sort(key=lambda v: v.get("created_at", ""), reverse=True)
        top = stable[:3]
        rows.append(
            {
                "name": name,
                "max_stable": c.get("max_stable_version"),
                "newest": c.get("newest_version"),
                "recent": [(v["num"], v.get("created_at", "")[:10]) for v in top],
            }
        )
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    sys.exit(main())
