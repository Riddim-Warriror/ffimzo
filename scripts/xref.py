#!/usr/bin/env python3
"""Find code references (push imm32 / mov reg,imm32) to a virtual address and
disassemble around each hit.

Usage: python scripts/xref.py 0x4e7a18 [0x4e7344 ...]
"""
import re
import struct
import sys

import pefile
from capstone import *

MEM = "vendor/omziff/analysis/Omziff.unpacked.mem"
IB = 0x400000
SECTIONS = [("CODE", 0x1000, 0xE8000), ("DATA", 0xE9000, 0xC000), ("BSS", 0xF5000, 0x4000),
            (".idata", 0xF9000, 0x3000), (".tls", 0xFC000, 0x1000), (".rdata", 0xFD000, 0x1000),
            (".reloc", 0xFE000, 0x10000), (".rsrc", 0x10E000, 0x1A000), ("adata", 0x12A000, 0x1000)]


def sec(rva):
    for n, a, s in SECTIONS:
        if a <= rva < a + s:
            return n
    return "?"


mem = open(MEM, "rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_32)

for arg in sys.argv[1:]:
    va = int(arg, 0)
    pat = struct.pack("<I", va)
    print("=== references to %s ===" % arg)
    n = 0
    for m in re.finditer(re.escape(pat), mem):
        off = m.start()
        # only report code-section references
        if sec(off) != "CODE":
            continue
        n += 1
        start = max(0, off - 24)
        print("  at VA %#x (rva %#x), ref is %d bytes into the instruction stream" %
              (IB + off, off, off - start))
        code = mem[start:off + 16]
        for ins in md.disasm(code, IB + start):
            mark = "   <== " if ins.address <= IB + off < ins.address + len(ins.bytes) else "        "
            print("   %s%08x  %-20s %s %s" % (mark, ins.address, ins.bytes.hex(),
                                              ins.mnemonic, ins.op_str))
        print()
        if n > 12:
            print("  ...more")
            break
    if n == 0:
        print("  (no CODE-section references found)")
