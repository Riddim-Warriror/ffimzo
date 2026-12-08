#!/usr/bin/env python3
"""Orchestrator-level independent verification of Phase 2 crypto-table claims.

Deliberately independent of the worker's scripts:
  * the AES S-box is DERIVED here from GF(2^8) inversion + affine transform,
    not copied from the worker's JSON or from a published hex dump;
  * the inverse S-box is derived by back-substitution of the derived forward box;
  * Blowfish / CAST-128 heads are compared against their published constants;
  * VA -> file offset mapping is done here via pefile section headers.

Exit code 0 means every checked claim matched. Run from the project root:
    .venv/bin/python scripts/verify_phase2_tables_orchestrator.py
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pefile

IMAGE = Path("vendor/omziff/analysis/Omziff.unpacked.pe")


def derive_aes_sbox() -> bytes:
    def gf_mul(a: int, b: int) -> int:
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi:
                a ^= 0x1B
            b >>= 1
        return p

    def gf_inv(a: int) -> int:
        if a == 0:
            return 0
        for x in range(1, 256):
            if gf_mul(a, x) == 1:
                return x
        raise AssertionError("no inverse")

    def rotl8(x: int, n: int) -> int:
        return ((x << n) | (x >> (8 - n))) & 0xFF

    out = []
    for a in range(256):
        inv = gf_inv(a)
        out.append(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63)
    return bytes(out)


def main() -> int:
    pe = pefile.PE(str(IMAGE), fast_load=True)
    ib = pe.OPTIONAL_HEADER.ImageBase
    raw = IMAGE.read_bytes()

    def read_va(va: int, n: int) -> bytes:
        rva = va - ib
        for s in pe.sections:
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + span:
                off = s.PointerToRawData + (rva - s.VirtualAddress)
                return raw[off:off + n]
        raise AssertionError(f"VA 0x{va:x} not in any section")

    sbox = derive_aes_sbox()
    inv_sbox = bytes(sbox.index(i) for i in range(256))
    assert sbox[:4] == bytes.fromhex("637c777b"), "derivation self-check failed"

    checks = {
        "AES forward S-box @0x4edad0": (0x4EDAD0, sbox, 256),
        "AES inverse S-box @0x4efbd0": (0x4EFBD0, inv_sbox, 256),
        "Blowfish P-array @0x4f27c8": (
            0x4F27C8,
            struct.pack("<6I", 0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0),
            24,
        ),
        "Blowfish S-box0 @0x4f2810": (
            0x4F2810,
            struct.pack("<4I", 0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7),
            16,
        ),
        "CAST-128 S1 @0x4ebad0": (
            0x4EBAD0,
            struct.pack("<4I", 0x30FB40D4, 0x9FA0FF0B, 0x6BECCD2F, 0x3F258C7A),
            16,
        ),
    }

    failures = 0
    for name, (va, expect, n) in checks.items():
        got = read_va(va, n)
        ok = got == expect[:n]
        failures += 0 if ok else 1
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {n} bytes")

    # Structural assertion: the .omf rejoin marker and its adjacent error strings.
    marker = read_va(0x4E7A18, 32)
    ok = marker.startswith(b"OMZIFF MAIN FILE")
    failures += 0 if ok else 1
    print(f"[{'PASS' if ok else 'FAIL'}] .omf marker 'OMZIFF MAIN FILE' @0x4e7a18")

    # Provenance string the worker reported.
    build = read_va(0x4E7BD8, 96).split(b"\x00")[0]
    ok = b"Unit1.pas" in build and b"Omziff" in build
    failures += 0 if ok else 1
    print(f"[{'PASS' if ok else 'FAIL'}] Delphi build path @0x4e7bd8: {build.decode('cp1252', 'replace')}")

    print(f"\n{'ALL CHECKS PASSED' if not failures else f'{failures} CHECK(S) FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
