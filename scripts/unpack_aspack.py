#!/usr/bin/env python3
"""Static ASPack unpacker for Omziff.exe (Unicorn x86-32 emulation).

Never executes the target natively and never executes recovered Omziff code:
emulation is stopped at the moment the packer stub transfers control to the
recovered original entry point (OEP).

How it works
------------
* A synthetic 32-bit address space is built from the PE headers + raw sections.
* The packer stub's own 3-slot kernel32 IAT (RVA 0x128F5C: GetProcAddress /
  GetModuleHandleA / LoadLibraryA) is filled with synthetic thunk addresses in a
  private page, and those addresses are hooked so the stub's loader-path API
  calls are serviced (and logged) without any real Windows DLL.
* The stub decompresses 4 aPLib blocks (CODE, DATA, .idata, .rsrc), applies its
  compressed relocation table, resolves the original API addresses dynamically via
  GetModuleHandleA + GetProcAddress (LoadLibraryA is in the stub's own IAT but is
  never invoked), and finally patches the immediate of its own `push imm32; ret` at
  VA 0x5283BB with ImageBase + 0xE8ABC and returns there.
* We hook the write to 0x5283BB: the written value IS the OEP. Emulation stops
  on that write, before the transfer, and the image is dumped.

Usage:  .venv/bin/python scripts/unpack_aspack.py [exe] [dump] [jsonlog]
"""
import hashlib
import json
import struct
import sys

import pefile
from unicorn import *
from unicorn.x86_const import *

SRC = sys.argv[1] if len(sys.argv) > 1 else "vendor/omziff/original/Omziff.exe"
BASE = "vendor/omziff/analysis"
DUMP = sys.argv[2] if len(sys.argv) > 2 else BASE + "/Omziff.unpacked.mem"
PE_FILE = sys.argv[3] if len(sys.argv) > 3 else BASE + "/Omziff.unpacked.pe"
JSONLOG = sys.argv[4] if len(sys.argv) > 4 else BASE + "/unpack_report.json"

MAX_INSTR = 300_000_000
CHUNK = 1_000_000

# ASPack stub-internal addresses (VA), determined by static analysis of the stub:
#   0x5283BA = `push imm32` in the epilogue; the imm32 at 0x5283BB is patched with the OEP
OEP_PATCH_VA = 0x5283BB

# synthetic API space
FAKE_BASE = 0x70000000
FAKE_SZ = 0x100000
KNOWN = {
    "GetModuleHandleA": 0x70000100,
    "LoadLibraryA": 0x70000110,
    "GetProcAddress": 0x70000120,
    "VirtualAlloc": 0x70000130,
    "VirtualFree": 0x70000140,
    "ExitProcess": 0x70000150,
    "MessageBoxA": 0x70000160,
    "wsprintfA": 0x70000170,
}
HEAP_BASE = 0x60000000
HEAP_SZ = 0x4000000
STACK = 0x00300000
STACK_SZ = 0x00100000

raw = open(SRC, "rb").read()
pe = pefile.PE(SRC)
IB = pe.OPTIONAL_HEADER.ImageBase
EP = IB + pe.OPTIONAL_HEADER.AddressOfEntryPoint
IMG_SIZE = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
HDR = pe.OPTIONAL_HEADER.SizeOfHeaders

code_sec = next(s for s in pe.sections if s.Name.startswith(b"CODE"))
CODE_LO = IB + code_sec.VirtualAddress
CODE_HI = IB + code_sec.VirtualAddress + code_sec.Misc_VirtualSize
BLOCK_DESTS = {0x401000, 0x4E9000, 0x4F9000, 0x50F9D4}  # aPLib block destinations

uc = Uc(UC_ARCH_X86, UC_MODE_32)
uc.mem_map(IB, IMG_SIZE)
uc.mem_map(STACK, STACK_SZ)
uc.mem_map(HEAP_BASE, HEAP_SZ)
uc.mem_map(FAKE_BASE, FAKE_SZ)
uc.mem_write(IB, raw[:HDR])
for s in pe.sections:
    if s.SizeOfRawData:
        uc.mem_write(IB + s.VirtualAddress,
                     raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
uc.reg_write(UC_X86_REG_ESP, STACK + STACK_SZ - 0x1000)
uc.reg_write(UC_X86_REG_EBP, STACK + STACK_SZ - 0x1000)
uc.reg_write(UC_X86_REG_EIP, EP)

heap_ptr = HEAP_BASE
name_to_addr = {}
calls_log = []
alloc_log = []
stop = {"reason": None, "oep": None}


def read_cstr(addr, n=260):
    try:
        b = uc.mem_read(addr, n)
    except UcError:
        return None
    z = b.find(b"\x00")
    return bytes(b[:z if z >= 0 else n])


def fake_addr_for(name):
    if name in KNOWN:
        return KNOWN[name]
    if name not in name_to_addr:
        a = 0x70000200 + len(name_to_addr) * 0x10
        name_to_addr[name] = a
        uc.hook_add(UC_HOOK_CODE, api_thunk, begin=a, end=a)
    return name_to_addr[name]


def ret_stub(nargs, retval):
    """Simulate a stdcall return: pop return address, pop nargs dwords."""
    esp = uc.reg_read(UC_X86_REG_ESP)
    ra = struct.unpack("<I", uc.mem_read(esp, 4))[0]
    uc.reg_write(UC_X86_REG_EAX, retval & 0xFFFFFFFF)
    uc.reg_write(UC_X86_REG_ESP, esp + 4 + 4 * nargs)
    uc.reg_write(UC_X86_REG_EIP, ra)


def api_thunk(uc_, address, size, user):
    global heap_ptr
    name = next((k for k, v in KNOWN.items() if v == address), None) or \
        next((k for k, v in name_to_addr.items() if v == address), "<unknown>")
    esp = uc.reg_read(UC_X86_REG_ESP)
    ra = struct.unpack("<I", uc.mem_read(esp, 4))[0]
    if name in ("GetModuleHandleA", "LoadLibraryA"):
        nm = (read_cstr(struct.unpack("<I", uc.mem_read(esp + 4, 4))[0]) or b"").decode("latin1")
        calls_log.append({"fn": name, "arg": nm, "from": hex(ra)})
        is_k32 = nm.lower() == "kernel32.dll"
        ret_stub(1, IB if is_k32 else FAKE_BASE + 0x80000 + (hash(nm) & 0xFFC))
    elif name == "GetProcAddress":
        nm = (read_cstr(struct.unpack("<I", uc.mem_read(esp + 8, 4))[0]) or b"").decode("latin1")
        calls_log.append({"fn": name, "arg": nm, "from": hex(ra)})
        ret_stub(2, fake_addr_for(nm))
    elif name == "VirtualAlloc":
        _a0, sz, _t, _p = (struct.unpack("<I", uc.mem_read(esp + 4 + 4 * i, 4))[0] for i in range(4))
        n = (sz + 0xFFF) & ~0xFFF
        a = heap_ptr
        heap_ptr += n
        alloc_log.append({"addr": hex(a), "size": hex(sz), "ret": hex(ra)})
        ret_stub(4, a)
    elif name == "VirtualFree":
        ret_stub(3, 1)
    else:
        calls_log.append({"fn": name, "arg": "", "from": hex(ra)})
        stop["reason"] = "unexpected API %s" % name
        uc.emu_stop()


def on_oep_patch(uc_, access, address, size, value, user):
    """The stub writes the OEP into its own `push imm32` immediate."""
    if address <= OEP_PATCH_VA < address + size or address == OEP_PATCH_VA:
        try:
            v = struct.unpack("<I", uc_.mem_read(OEP_PATCH_VA, 4))[0]
        except UcError:
            return
        if CODE_LO <= v < CODE_HI:
            stop["oep"] = v
            stop["reason"] = "OEP patched into stub epilogue immediate at %#x" % OEP_PATCH_VA
            uc_.emu_stop()


def on_code_in_recovered(uc_, address, size, user):
    """Fallback: first instruction executed inside the recovered CODE section."""
    if address in BLOCK_DESTS:
        return  # packer's own `mov byte[dest],0xC3; call dest` anti-trace trick
    if stop["oep"] is None:
        stop["oep"] = address
        stop["reason"] = "control transferred to recovered CODE at %#x" % address
    uc_.emu_stop()


def on_mem_invalid(uc_, access, address, size, value, user):
    stop["reason"] = "invalid memory access %s at %#x from EIP %#x" % (
        access, address, uc_.reg_read(UC_X86_REG_EIP))
    uc_.emu_stop()
    return False


uc.hook_add(UC_HOOK_MEM_INVALID, on_mem_invalid)
uc.hook_add(UC_HOOK_MEM_WRITE, on_oep_patch, begin=OEP_PATCH_VA, end=OEP_PATCH_VA + 4)
uc.hook_add(UC_HOOK_CODE, on_code_in_recovered, begin=CODE_LO, end=CODE_HI - 1)
for nm, a in KNOWN.items():
    uc.hook_add(UC_HOOK_CODE, api_thunk, begin=a, end=a)

# Fill the packer stub's own kernel32 IAT with synthetic thunks
stub_iat = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    if d.dll.lower() != b"kernel32.dll":
        continue
    for i, imp in enumerate(d.imports):
        stub_iat[imp.name.decode()] = IB + d.struct.FirstThunk + 4 * i
for nm, addr in stub_iat.items():
    uc.mem_write(addr, struct.pack("<I", fake_addr_for(nm)))

# ---- run ------------------------------------------------------------------------
total = 0
try:
    while total < MAX_INSTR and stop["oep"] is None and stop["reason"] is None:
        uc.emu_start(uc.reg_read(UC_X86_REG_EIP), 0, count=CHUNK)
        total += CHUNK
except UcError as e:
    if stop["reason"] is None:
        stop["reason"] = "UcError: %s (EIP %#x)" % (e, uc.reg_read(UC_X86_REG_EIP))

report = {
    "source": SRC,
    "source_sha256": hashlib.sha256(raw).hexdigest(),
    "image_base": hex(IB),
    "packed_entry_point_va": hex(EP),
    "oep_va": hex(stop["oep"]) if stop["oep"] else None,
    "oep_rva": hex(stop["oep"] - IB) if stop["oep"] else None,
    "oep_detection": stop["reason"],
    "instructions_emulated": total,
    "api_calls": calls_log,
    "allocations": alloc_log,
}

if stop["oep"]:
    # ---- reconstruct loadable-looking artifacts ---------------------------------
    # (1) the raw in-memory image: byte offset == RVA
    mem = bytearray(uc.mem_read(IB, IMG_SIZE))
    asp = next(s for s in pe.sections if b"aspack" in s.Name)
    mem[asp.VirtualAddress:asp.VirtualAddress + asp.Misc_VirtualSize] = b"\x00" * asp.Misc_VirtualSize
    e_lfanew = struct.unpack_from("<I", mem, 0x3C)[0]
    opt = e_lfanew + 24
    struct.pack_into("<I", mem, opt + 16, stop["oep"] - IB)               # AddressOfEntryPoint
    dirs = opt + 96
    struct.pack_into("<II", mem, dirs + 1 * 8, 0xF9000, 0x2C00)           # IMPORT
    struct.pack_into("<II", mem, dirs + 2 * 8, 0x10E000, 0x1A000)         # RESOURCE
    struct.pack_into("<II", mem, dirs + 9 * 8, 0, 0)                      # TLS dropped
    struct.pack_into("<II", mem, dirs + 12 * 8, 0xF9000, 0x2C00)          # IAT
    struct.pack_into("<II", mem, dirs + 5 * 8, 0, 0)                      # BASERELOC dropped
    open(DUMP, "wb").write(bytes(mem))
    report["dump"] = DUMP
    report["dump_sha256"] = hashlib.sha256(bytes(mem)).hexdigest()
    report["dump_size"] = len(mem)

    # (2) a normalised on-disk PE: PointerToRawData == RVA so pefile can parse it
    keep = [s for s in pe.sections if b"aspack" not in s.Name and b"adata" not in s.Name]
    out = bytearray(bytes(mem[:pe.OPTIONAL_HEADER.SizeOfHeaders]))
    struct.pack_into("<H", out, e_lfanew + 6, len(keep))                  # NumberOfSections
    sec_tab = e_lfanew + 24 + pe.FILE_HEADER.SizeOfOptionalHeader
    body = bytearray()
    for i, s in enumerate(keep):
        off = sec_tab + 40 * i
        vsz = s.Misc_VirtualSize
        if len(body) < s.VirtualAddress - pe.OPTIONAL_HEADER.SizeOfHeaders:
            body += b"\x00" * (s.VirtualAddress - pe.OPTIONAL_HEADER.SizeOfHeaders - len(body))
        struct.pack_into("<II", out, off + 8, vsz, s.VirtualAddress)      # VirtualSize, VirtualAddress
        struct.pack_into("<II", out, off + 16, vsz, s.VirtualAddress)     # SizeOfRawData, PointerToRawData
        body += bytes(mem[s.VirtualAddress:s.VirtualAddress + vsz])
    # drop the now-removed sections' directory entries elsewhere is unnecessary
    for i in range(len(keep), 16):
        try:
            struct.pack_into("<II", out, dirs + 8 * i, 0, 0)
        except struct.error:
            break
    struct.pack_into("<II", out, dirs + 1 * 8, 0xF9000, 0x2C00)
    struct.pack_into("<II", out, dirs + 2 * 8, 0x10E000, 0x1A000)
    struct.pack_into("<II", out, dirs + 12 * 8, 0xF9000, 0x2C00)
    out += body
    open(PE_FILE, "wb").write(bytes(out))
    report["pe_file"] = PE_FILE
    report["pe_file_sha256"] = hashlib.sha256(bytes(out)).hexdigest()
    report["pe_file_size"] = len(out)

open(JSONLOG, "w").write(json.dumps(report, indent=2))
print(json.dumps({k: v for k, v in report.items() if k not in ("api_calls", "allocations")}, indent=2))
print("api calls:", len(calls_log), " allocations:", len(alloc_log))
print("distinct GetProcAddress names:", len({c["arg"] for c in calls_log if c["fn"] == "GetProcAddress"}))
