#!/usr/bin/env python3
"""Identify cryptographic implementations in the unpacked Omziff image by
matching published algorithm constants.

Tables are generated from their mathematical definitions (scripts/crypto_constants.py)
where possible, so reported match lengths are the true number of consecutive
matching table entries, not just a transcribed prefix.

Usage: .venv/bin/python scripts/scan_crypto_constants.py [mem] [out.json]
"""
import json
import struct
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
import crypto_constants as C

MEM = sys.argv[1] if len(sys.argv) > 1 else "vendor/omziff/analysis/Omziff.unpacked.mem"
OUT = sys.argv[2] if len(sys.argv) > 2 else "vendor/omziff/analysis/crypto_hits.json"
IB = 0x400000
SECTIONS = [("CODE", 0x1000, 0xE8000), ("DATA", 0xE9000, 0xC000), ("BSS", 0xF5000, 0x4000),
            (".idata", 0xF9000, 0x3000), (".tls", 0xFC000, 0x1000), (".rdata", 0xFD000, 0x1000),
            (".reloc", 0xFE000, 0x10000), (".rsrc", 0x10E000, 0x1A000), (".adata", 0x12A000, 0x1000)]


def sec_of(rva):
    for n, a, s in SECTIONS:
        if a <= rva < a + s:
            return n
    return "?"


def w(*ws):
    return b"".join(struct.pack("<I", x) for x in ws)


BF_P, BF_S = C.blowfish_tables()
AES_SBOX, AES_RSBOX = C.aes_sboxes()
TW_Q0 = C.twofish_q0()
TW_Q1 = C.twofish_q1()

# name -> (bytes, total_units, unit_bytes, published_first)
TABLES = {
    "Blowfish P-array + S-boxes (pi digits)":
        (w(*BF_P) + b"".join(w(*s) for s in BF_S), 1042, 4,
         w(0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)),
    "Blowfish P-array only": (w(*BF_P), 18, 4, w(0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)),
    "Blowfish S-box 0": (w(*BF_S[0]), 256, 4, w(0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7)),
    "AES/Rijndael forward S-box": (AES_SBOX, 256, 1, bytes([0x63, 0x7C, 0x77, 0x7B])),
    "AES/Rijndael inverse S-box": (AES_RSBOX, 256, 1, bytes([0x52, 0x09, 0x6A, 0xD5])),
    "Twofish q0 permutation": (TW_Q0, 256, 1, bytes([0xA9, 0x67, 0xB3, 0xE8])),
    "Twofish q1 permutation": (TW_Q1, 256, 1, bytes([0x75, 0xF3, 0xC6, 0xF4])),
    "MD5 sine table T": (w(*C.md5_sine()), 64, 4, w(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)),
    "SHA-256 K constants": (w(*C.sha256_k()), 64, 4, w(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
    "MD5 initial state": (w(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476), 4, 4,
                          w(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)),
    "SHA-1 initial state": (w(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0), 5, 4,
                            w(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)),
    "RIPEMD-160 initial state": (w(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0), 5, 4,
                                 w(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)),
    "HAVAL/SHA-256 initial state (pi words)":
        (w(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19),
         8, 4, w(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)),
    "CAST-128 S-box 1 (prefix, 6 published words)":
        (w(0x30FB40D4, 0x9FA0FF0B, 0x6BECCD2F, 0x3F258C7A, 0x1E213F2F, 0x9C004DD3),
         6, 4, w(0x30FB40D4, 0x9FA0FF0B, 0x6BECCD2F, 0x3F258C7A)),
    "GOST 28147 test S-box set":
        (w(0x0004, 0x000A, 0x0009, 0x0002, 0x000D, 0x0008, 0x0000, 0x000E,
           0x0006, 0x000B, 0x0001, 0x000C, 0x0007, 0x000F, 0x0005, 0x0003), 16, 2,
         w(0x0004, 0x000A, 0x0009, 0x0002)),
    "IDEA multiplication table (ascending run)": (w(1, 2, 4, 8, 16, 32, 64, 128, 256, 512), 10, 2,
                                                  w(1, 2, 4, 8)),
    "RC5/RC6 P-constant chain": (w(0xB7E15163, 0x5618CB1C, 0xF45044D5, 0x9287BE8E), 4, 4,
                                 w(0xB7E15163, 0x5618CB1C, 0xF45044D5, 0x9287BE8E)),
}

# single-word presence probe: notable constants that may live as code immediates
PROBES = {
    "MD5/SHA-1 seed 0x67452301": 0x67452301,
    "MD5/SHA-1 seed 0xEFCDAB89": 0xEFCDAB89,
    "MD5/SHA-1 seed 0x98BADCFE": 0x98BADCFE,
    "MD5/SHA-1 seed 0x10325476": 0x10325476,
    "SHA-1 seed 0xC3D2E1F0": 0xC3D2E1F0,
    "SHA-1 round const 0x5A827999": 0x5A827999,
    "SHA-1 round const 0x6ED9EBA1": 0x6ED9EBA1,
    "SHA-1 round const 0x8F1BBCDC": 0x8F1BBCDC,
    "SHA-1 round const 0xCA62C1D6": 0xCA62C1D6,
    "SHA-256 seed 0x6A09E667": 0x6A09E667,
    "SHA-256 seed 0x5BE0CD19": 0x5BE0CD19,
    "Blowfish/pi word 0x243F6A88": 0x243F6A88,
    "Blowfish S0 word 0xD1310BA6": 0xD1310BA6,
    "CAST-128 S1 word 0x30FB40D4": 0x30FB40D4,
    "Twofish q0 head (LE word) 0xE8B367A9": 0xE8B367A9,
    "Rijndael sbox head (LE word) 0x7B777C63": 0x7B777C63,
    "IDEA 0x00010001 (mul[0])": 0x00010001,
    "RC5 golden ratio 0x9E3779B9": 0x9E3779B9,
    "MARS/TEA delta 0x9E3779B9": 0x9E3779B9,
    "HAVAL passes marker 0x00000003": 0x00000003,
}

mem = open(MEM, "rb").read()


def match_len(pat, unit, total_units, off):
    limit = min(total_units, len(pat) // unit, (len(mem) - off) // unit)
    n = 0
    while n < limit and mem[off + n * unit: off + (n + 1) * unit] == pat[n * unit:(n + 1) * unit]:
        n += 1
    return n


results = []
for name, (pat, units, unit, first) in TABLES.items():
    head = first if first else pat[:4 * unit]
    if not head:
        continue
    hits, start = [], 0
    while True:
        i = mem.find(head, start)
        if i < 0:
            break
        m = match_len(pat, unit, units, i)
        hits.append({"offset": hex(i), "rva": hex(i), "va": hex(IB + i), "section": sec_of(i),
                     "matched_units": m, "units_total": units, "unit_bytes": unit})
        start = i + 1
    results.append({"table": name, "pattern_head": head.hex(), "hits": hits})

probes = []
for name, val in PROBES.items():
    pat = struct.pack("<I", val)
    offs, start = [], 0
    while True:
        i = mem.find(pat, start)
        if i < 0 or len(offs) > 40:
            break
        offs.append({"va": hex(IB + i), "section": sec_of(i)})
        start = i + 1
    probes.append({"constant": name, "value": hex(val), "occurrences": len(offs), "where": offs[:12]})

report = {"image": MEM, "tables": results, "single_word_probes": probes}

# ---- structural discovery: 256-byte permutations (bijective S-boxes) -------------
perms = []
for i in range(0, len(mem) - 256, 16):
    win = mem[i:i + 256]
    if len(set(win)) == 256:
        perms.append({"va": hex(IB + i), "offset": hex(i), "section": sec_of(i),
                      "first16": win[:16].hex()})

# Twofish MDS matrix as a 4x4 byte matrix (row-major, as published)
TWOFISH_MDS_BYTES = bytes([0x01, 0xEF, 0x5B, 0x5B, 0x5B, 0xEF, 0xEF, 0x01,
                           0xEF, 0x5B, 0x01, 0xEF, 0xEF, 0x01, 0xEF, 0x5B])
mds = []
start = 0
while True:
    i = mem.find(TWOFISH_MDS_BYTES, start)
    if i < 0:
        break
    mds.append({"va": hex(IB + i), "section": sec_of(i)})
    start = i + 1

# 1024-word runs of pairwise-distinct dwords (Blowfish-shaped S-box blocks)
blocks = []
i = 0
step = 4
while i + 4096 <= len(mem):
    chunk = mem[i:i + 4096]
    ws = struct.unpack("<1024I", chunk)
    if len(set(ws)) > 1000:
        blocks.append({"va": hex(IB + i), "section": sec_of(i), "distinct": len(set(ws))})
        i += 4096
    else:
        i += 4096

report["structural"] = {"bijective_256byte_tables": perms, "twofish_mds_byte_matrix": mds,
                        "distinct_dword_4k_blocks": blocks}
open(OUT, "w").write(json.dumps(report, indent=1))

print("=== table matches ===")
for r in results:
    if not r["hits"]:
        print("%-46s NO HIT (searched %s)" % (r["table"], r["pattern_head"][:16]))
    for h in r["hits"]:
        print("%-46s HIT va=%s %-8s matched %d/%d units" %
              (r["table"], h["va"], h["section"], h["matched_units"], h["units_total"]))
print()
print("=== single-word constant probes ===")
for p in probes:
    print("%-42s %-10s occurrences=%d  %s" %
          (p["constant"], p["value"], p["occurrences"],
           " ".join(x["va"] + "/" + x["section"] for x in p["where"][:6])))
print("\nwrote", OUT)
print("\n=== structural ===")
print("256-byte permutation tables (bijective S-boxes):")
for p in perms:
    print("   va=%s %-8s first16=%s" % (p["va"], p["section"], p["first16"]))
print("Twofish MDS byte-matrix hits:", mds)
print("1024-distinct-dword 4KiB blocks:", blocks)
