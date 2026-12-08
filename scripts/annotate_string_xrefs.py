#!/usr/bin/env python3
"""Annotate a code range with the string literals it references.

Delphi loads AnsiString literals with `mov reg, imm32` / `push imm32`. Walking
the range with a byte-resync linear sweep, every immediate that points at a
readable ASCII string in the image is reported with its instruction address.

Usage: python scripts/annotate_string_xrefs.py 0x4e4000 0x4e9000
"""
import struct
import sys

from capstone import *

MEM = "vendor/omziff/analysis/Omziff.unpacked.mem"
IB = 0x400000
lo = int(sys.argv[1], 0) - IB
hi = int(sys.argv[2], 0) - IB
mem = open(MEM, "rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_32)


def cstr(va):
    o = va - IB
    if not (0 <= o < len(mem) - 4):
        return None
    e = mem.find(b"\x00", o)
    if e < 0 or e - o > 200 or e - o < 3:
        return None
    s = mem[o:e]
    if not all(32 <= c < 127 or c in (9, 10, 13) for c in s):
        return None
    return s.decode("latin1")


def imm_of(b):
    """Return the imm32 of a 5-byte push/mov/mov-mem instruction, else None."""
    if len(b) == 5 and (b[0] == 0x68 or 0xB8 <= b[0] <= 0xBF):
        return struct.unpack_from("<I", b, 1)[0]
    if len(b) == 6 and b[0] == 0xC7 and b[1] in (0x05,):
        return struct.unpack_from("<I", b, 2)[0]
    if len(b) == 7 and b[0] == 0xC7 and b[1] in (0x45,):
        return struct.unpack_from("<I", b, 3)[0]
    return None


i = lo
found = []
while i < hi:
    got = None
    for ins in md.disasm(mem[i:i + 15], IB + i):
        got = ins
        break
    if got is None:
        i += 1
        continue
    imm = imm_of(bytes(got.bytes))
    if imm is not None:
        s = cstr(imm)
        if s:
            found.append((got.address, hex(imm), s))
    i += len(got.bytes)

seen = set()
for a, t, s in found:
    if (a, s) in seen:
        continue
    seen.add((a, s))
    print("%08x  -> %-10s %r" % (a, t, s))
print("total string references:", len(seen))
