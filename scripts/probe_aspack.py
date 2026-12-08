#!/usr/bin/env python3
"""Diagnostic probe: run the ASPack stub under Unicorn and report what it touches.

Static-only: the target is never executed natively. This drives a synthetic
x86-32 memory image built from the PE headers/raw sections.
"""
import sys
from unicorn import *
from unicorn.x86_const import *
import pefile

PATH = sys.argv[1] if len(sys.argv) > 1 else "vendor/omziff/original/Omziff.exe"
raw = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
EP = IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint
IMG_SIZE = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
HDR = pe.OPTIONAL_HEADER.SizeOfHeaders

STACK = 0x100000
STACK_SZ = 0x100000
HEAP = 0x60000000
HEAP_SZ = 0x1000000

uc = Uc(UC_ARCH_X86, UC_MODE_32)
uc.mem_map(IB, IMG_SIZE)
uc.mem_map(STACK, STACK_SZ)
uc.mem_map(HEAP, HEAP_SZ)
uc.mem_write(IB, raw[:HDR])
for s in pe.sections:
    if s.SizeOfRawData:
        uc.mem_write(IB + s.VirtualAddress, raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
uc.reg_write(UC_X86_REG_ESP, STACK + STACK_SZ - 0x1000)
uc.reg_write(UC_X86_REG_EBP, STACK + STACK_SZ - 0x1000)

CODE_LO = IB + 0x1000
CODE_HI = IB + 0xE9000
events = []
seen_eip = []


def on_code(uc, address, size, user):
    seen_eip.append(address)


def on_mem_invalid(uc, access, address, size, value, user):
    tag = {UC_MEM_READ: "READ", UC_MEM_WRITE: "WRITE", UC_MEM_FETCH: "FETCH",
           UC_MEM_FETCH_UNMAPPED: "FETCH_UNMAPPED", UC_MEM_WRITE_UNMAPPED: "WRITE_UNMAPPED",
           UC_MEM_READ_UNMAPPED: "READ_UNMAPPED"}.get(access, str(access))
    if len(events) < 60:
        events.append((tag, address, size, value,
                       uc.reg_read(UC_X86_REG_EIP), uc.reg_read(UC_X86_REG_ESP)))
    return False


uc.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)

# Chunked run so we can watch EIP without a per-instruction Python callback.
eip = EP
total = 0
CHUNK = 5000
limits = []
try:
    while total < 200_000_000:
        start = uc.reg_read(UC_X86_REG_EIP)
        uc.emu_start(start, 0, count=CHUNK)
        total += CHUNK
        cur = uc.reg_read(UC_X86_REG_EIP)
        limits.append(cur)
        if cur == start and total > CHUNK:
            events.append(("STUCK", hex(cur), 0, 0, cur, 0))
            break
except UcError as e:
    print("UcError:", e)
    print("EIP:", hex(uc.reg_read(UC_X86_REG_EIP)))
    print("ESP:", hex(uc.reg_read(UC_X86_REG_ESP)))

print("total instr (approx):", total)
print("last EIPs:", [hex(x) for x in limits[-15:]])
print("invalid-memory events:")
for e in events:
    print("  ", e)
