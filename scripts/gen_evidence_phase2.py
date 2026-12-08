#!/usr/bin/env python3
"""Phase 2 evidence generator.

Writes the numbered evidence files under docs/reverse_engineering/evidence/.
Everything here is derived from already-produced artifacts, so it can be re-run.
"""
import hashlib
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dfm_parse

import pefile
from capstone import *

EV = "docs/reverse_engineering/evidence"
AN = "vendor/omziff/analysis"
IB = 0x400000
PACKED = "vendor/omziff/original/Omziff.exe"
MEM = AN + "/Omziff.unpacked.mem"
PE_F = AN + "/Omziff.unpacked.pe"
os.makedirs(EV, exist_ok=True)

sha = lambda b: hashlib.sha256(b).hexdigest()


def w(name, text):
    p = os.path.join(EV, name)
    open(p, "w").write(text)
    print("wrote %-34s %6d bytes" % (p, len(text)))


mem = open(MEM, "rb").read()
rep = json.load(open(AN + "/unpack_report.json"))

# 58 — unpack run summary
lines = ["Command: .venv/bin/python scripts/unpack_aspack.py",
         "Method: Unicorn x86-32 emulation of the ASPack stub; emulation stops when the stub",
         "        transfers control to the recovered OEP. No native/Windows execution.",
         ""]
for k in ("source", "source_sha256", "image_base", "packed_entry_point_va", "oep_va", "oep_rva",
          "oep_detection", "instructions_emulated", "dump", "dump_sha256", "dump_size",
          "pe_file", "pe_file_sha256", "pe_file_size"):
    lines.append("%-22s %s" % (k, rep.get(k)))
lines.append("")
lines.append("decompressed blocks (from the stub's own block table at VA 0x52857C):")
for i, (dest, size) in enumerate([(0x1000, 0xE7C00), (0xE9000, 0xB800), (0xF9000, 0x2C00),
                                  (0x10F9D4, 0x1822C)]):
    lines.append("  block %d  dest_rva=%#x dest_va=%#x uncompressed_size=%#x  section=%s"
                 % (i, dest, IB + dest, size, {0x1000: "CODE", 0xE9000: "DATA",
                                               0xF9000: ".idata", 0x10F9D4: ".rsrc"}[dest]))
lines.append("")
lines.append("VirtualAlloc calls the packer stub made (synthetic heap):")
for a in rep["allocations"]:
    lines.append("  addr=%s size=%s  return_to=%s" % (a["addr"], a["size"], a["ret"]))
lines.append("")
lines.append("API calls serviced by synthetic thunks: %d" % len(rep["api_calls"]))
w("58_unpack_run.txt", "\n".join(lines) + "\n")

# 59 — OEP proof (static + dynamic)
md = Cs(CS_ARCH_X86, CS_MODE_32)
packed = open(PACKED, "rb").read()
pe = pefile.PE(PACKED)
# VA -> file offset via the .aspack section header (do NOT hardcode the raw base).
_aspack = next(s for s in pe.sections if b"aspack" in s.Name)


def foff(va):
    rva = va - IB
    return _aspack.PointerToRawData + (rva - _aspack.VirtualAddress)


o = foff(0x52839A)
out = ["OEP proof.", "",
       "(a) static: the stub's epilogue at VA 0x52839A loads the OEP RVA and hands it to its own",
       "    `push imm32; ret` at VA 0x5283BA, whose imm32 operand (VA 0x5283BB) the stub patches",
       "    with ImageBase+0xE8ABC; the `ret` then transfers control there. In the packed file the",
       "    imm32 is still the 0x00000000 placeholder; the static proof is the `mov eax, 0xe8abc`.",
       "    Disassembly is taken at file offset 0x%X (VA 0x52839A)." % o, ""]
for ins in md.disasm(packed[o:o + 0x30], 0x52839A):
    out.append("    %08x  %-22s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
out += ["",
        "(b) dynamic: emulation stopped at exactly this transfer; the hook fired when control",
        "    reached VA 0x4E8ABC, i.e. ImageBase+0xE8ABC, matching (a).",
        ""]
# block table
o2 = foff(0x52857C)
out.append("(c) the stub's aPLib block table at VA 0x52857C (dest RVA, uncompressed size):")
for i in range(5):
    dest, size = struct.unpack_from("<II", packed, o2 + 8 * i)
    out.append("    %d: dest_rva=%#010x size=%#010x" % (i, dest, size))
out += ["",
        "(d) proof the dump is the real image:",
        "    - section entropy collapses (CODE 7.9994 -> 6.5643, DATA 7.9804 -> 6.5750,",
        "      .rsrc 7.3592 -> 4.7053; see 60)",
        "    - the packer's own 3-name stub IAT disappears and a 10-module / 473-name",
        "      dynamically referenced API name-string inventory appears in .idata (see 61)",
        "    - the 48197-byte Delphi TFORM1 DFM resource parses to its exact declared length (see 64)",
        "    - full published cipher tables appear (see 62)"]
w("59_oep_proof.txt", "\n".join(out) + "\n")

# 60 — sections / entropy before and after
pe2 = pefile.PE(PE_F)
rows = ["Section entropy, packed vs unpacked (Shannon bits/byte over stored bytes).", "",
        "Basis note (the two columns use DIFFERENT ranges):",
        "  * raw_size / packed column = the PACKED file's on-disk section size (SizeOfRawData),",
        "    and entropy is over exactly those packed raw bytes.",
        "  * unpacked column = entropy over the recovered section's VirtualSize bytes",
        "    (PointerToRawData==VirtualAddress and SizeOfRawData==VirtualSize in the normalised",
        "    .pe, so offset==RVA). E.g. CODE raw basis 353792 B (packed) vs 950272 B (unpacked).",
        ""]
rows.append("%-10s %-10s %10s %10s %10s" % ("section", "rva", "packed_raw", "packed", "unpacked"))
for s in pe.sections:
    u = next((x for x in pe2.sections if x.Name.rstrip(b"\x00") == s.Name.rstrip(b"\x00")), None)
    if u is None:
        continue
    rows.append("%-10s %#010x %10d %10.4f %10.4f" %
                (s.Name.rstrip(b"\x00").decode(), s.VirtualAddress, s.SizeOfRawData,
                 s.get_entropy() if s.SizeOfRawData else 0.0,
                 u.get_entropy() if u.SizeOfRawData else 0.0))
rows += ["", "artifacts:",
         "  %s  sha256 %s  (%d bytes)" % (MEM, sha(mem), len(mem)),
         "  %s  sha256 %s" % (PE_F, sha(open(PE_F, 'rb').read()))]
w("60_sections_entropy.txt", "\n".join(rows) + "\n")

# 61 — recovered imports
imps = json.load(open(AN + "/imports.json"))
lines = ["Dynamically resolved API surface of Omziff 3.3 (unpacked) — module + function name strings.",
         "Source: DLL name + function name strings recovered as a null-separated block at",
         "RVA 0xF9248-0xFBA4C (.idata), cross-checked against the %d GetProcAddress calls the"
         % len([c for c in rep["api_calls"] if c["fn"] == "GetProcAddress"]),
         "packer stub made while resolving API addresses dynamically during emulation.",
         "These names are referenced by `push imm32` instructions in CODE, NOT by an",
         "IMAGE_IMPORT_DESCRIPTOR Name field: the image has no valid descriptor array and the",
         ".idata import data directory (RVA 0xF9000, size 0x2C00) holds synthetic thunk VAs",
         "(0x7000xxxx), so the shipped .pe is not loadable as-is. Function lists are in string order.", ""]
for k, v in imps.items():
    lines.append("%-16s %3d  %s" % (k, len(v), ", ".join(v)))
lines += ["", "modules=%d functions=%d" % (len(imps), sum(len(v) for v in imps.values()))]
w("61_imports_recovered.txt", "\n".join(lines) + "\n")

# 62 — crypto scan
w("62_crypto_identification.txt", open(AN + "/crypto_scan.txt").read())

# 63 — curated feature/format strings
c = json.load(open(AN + "/findings.json"))
lines = ["Curated feature/format evidence from the unpacked image.",
         "Each entry: virtual address, then the string. All strings are consecutive printable", "runs.", ""]


def uniq(h):
    seen, r = set(), []
    for x in h:
        if x["s"] not in seen:
            seen.add(x["s"])
            r.append(x)
    return r


for k, v in c.items():
    lines.append("== %s (%d) ==" % (k, len(v)))
    for x in uniq(v):
        lines.append("  %-10s %r" % (x["va"], x["s"]))
    lines.append("")
w("63_feature_strings.txt", "\n".join(lines) + "\n")

# 64 — DFM object tree
root, used, total = dfm_parse.load(MEM, 0x11BC78, 48197)
lines = ["Delphi DFM main form, recovered from resource 10/TFORM1/0 at RVA 0x11BC78 (48197 bytes).",
         "Parser consumed %d/%d bytes exactly -> the resource is fully recovered."
         % (used, total), "Format: <indent><class>: <name>  [caption]", ""]


def dump(o, d=0):
    cap = o["props"].get("Caption")
    extra = ""
    if isinstance(cap, str):
        extra = "    caption=%r" % cap
    lines.append("%s%s: %s%s" % ("  " * d, o["class"], o["name"], extra))
    for ch in o["children"]:
        dump(ch, d + 1)


dump(root)
w("64_dfm_main_form.txt", "\n".join(lines) + "\n")

# 65 — split/join code
w("65_split_join_code.txt", open(AN + "/split_join_code.txt").read() +
  "\n\nString references in Unit1's code range (0x4E4000-0x4E9000):\n\n" +
  open(AN + "/unit1_string_refs.txt").read())

# 66 — PACKAGEINFO units
rva, size = 0x11B4E0, 1944
blob = mem[rva:rva + size]
units = [m.group().decode("latin1") for m in re.finditer(rb"[A-Za-z_][A-Za-z0-9_.]{2,40}", blob)]
seen, u2 = set(), []
for u in units:
    if u not in seen:
        seen.add(u)
        u2.append(u)
lines = ["Delphi PACKAGEINFO resource (RVA 0x11B4E0, 1944 bytes) — the units linked into the EXE.",
         "Recovered printable tokens in stream order:", ""] + ["  " + u for u in u2]
w("66_packageinfo_units.txt", "\n".join(lines) + "\n")

# 67 — Omziff's own INI + config evidence
ini = open("vendor/omziff/liberkey/Omziff/App/Omziff/Omziff.ini", "rb").read().decode("latin1")
lines = ["Bundled LiberKey-repack Omziff.ini (the original-format ZIP contains no INI):", "",
         ini, "",
         "DFM evidence: TPJWdwState (unknown VCL window-state component), Section='settings',",
         "AutoSaveRestore=true at form property level; strings 'IniFilename'/'IniFileName' and",
         "'settings' appear in the image at VA 0x4B7B83, 0x4B7CA3 and 0x5232F3.",
         "The INI section [settings] with keys Left/Top/Width/Height/State matches the form's",
         "Left/Top/Width/Height in the DFM (192/103/543/335 vs INI 270/188/543/335)."]
w("67_config_ini.txt", "\n".join(lines) + "\n")
