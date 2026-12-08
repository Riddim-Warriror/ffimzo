#!/usr/bin/env python3
"""Independent Phase 2 verification of the unpacked Omziff image and its evidence.

WHAT THIS PROVES
----------------
* The unpacked image on disk is byte-identical to the dump that was analysed
  (SHA-256 of Omziff.unpacked.mem / .pe pinned).
* The recovered OEP is real: the packed stub's own epilogue loads OEP RVA
  0xE8ABC and hands it to a `push imm32; ret`, and the unpacked PE's
  AddressOfEntryPoint is 0xE8ABC inside the recovered CODE section.
* The published cipher tables are physically present at the recorded VAs,
  re-derived here from their mathematical definitions / published constants and
  compared against the RAW image bytes -- independent of crypto_hits.json.
* The crypto scan's NEGATIVE results are reproducible from raw bytes.
* The JSON evidence (crypto_hits.json) agrees with the raw bytes at every
  claimed hit VA (drift guard on the evidence file).
* The numbered evidence files 58..67 exist and still carry their anchor facts,
  and the feature-matrix placeholder/classification invariants hold.

WHAT THIS DOES NOT PROVE
------------------------
* That the binary executes, or that ANY cipher is selected at run time. There is
  no execution, no call site and no known-answer vector here.
* That the dump is a faithful in-memory image beyond the OEP / import-recovery /
  entropy / structure arguments (05_unpacking.md §4).
* Correctness of any cipher implementation, or compatibility with original
  Omziff files (there is no original-format sample and no Windows host).
* Any mode, IV, padding, salt, KDF or RNG property -- none is evidenced.

Image-dependent checks SKIP (with a printed notice), not pass, when the
git-ignored vendor artifacts are absent. Document/evidence checks always run and
fail on drift.

Run from the project root:  .venv/bin/python tests/verify_phase2.py
"""
from __future__ import annotations

import hashlib
import json
import math
import pathlib
import re
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
AN = ROOT / "vendor/omziff/analysis"
EV = ROOT / "docs/reverse_engineering/evidence"
IB = 0x400000

MEM = AN / "Omziff.unpacked.mem"
PE = AN / "Omziff.unpacked.pe"
PACKED = ROOT / "vendor/omziff/original/Omziff.exe"
HITS = AN / "crypto_hits.json"

MEM_SHA256 = "bfaae4811cb1056a96a5ec60f62a35c340ba6e718844db7661e052a467b16354"
PE_SHA256 = "452aeb2c8f2304c784e3b9df07f8c9694465a2f5374684dd68cc59c9151ff33c"
SRC_SHA256 = "780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7"
OEP_VA = 0x4E8ABC
OEP_RVA = 0xE8ABC
# Phase 3 retired the Phase 1/2 placeholder literal; every cell that is still
# unknown now carries exactly one of these two literals.
PLACEHOLDERS = ("unknown — requires execution/Phase 4", "unestablished — no evidence")

sys.path.insert(0, str(ROOT / "scripts"))
import crypto_constants as C  # noqa: E402


def _image() -> bytes | None:
    for p in (MEM, PE):
        if p.is_file():
            return p.read_bytes()  # offset == RVA for both dumps
    return None


def _entropy(b: bytes) -> float:
    """Shannon entropy (bits/byte) over the given raw bytes."""
    if not b:
        return 0.0
    from collections import Counter
    n = len(b)
    counts = Counter(b)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def _sha256(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Phase2Tests(unittest.TestCase):
    # ---- image identity --------------------------------------------------------
    def test_unpacked_image_hashes(self):
        if not MEM.is_file() and not PE.is_file():
            self.skipTest("unpacked image absent (git-ignored vendor/); regenerate with scripts/unpack_aspack.py")
        if MEM.is_file():
            self.assertEqual(_sha256(MEM), MEM_SHA256, "Omziff.unpacked.mem drifted")
            self.assertEqual(MEM.stat().st_size, 1224704)
        if PE.is_file():
            self.assertEqual(_sha256(PE), PE_SHA256, "Omziff.unpacked.pe drifted")
            self.assertEqual(PE.stat().st_size, 1212416)

    # ---- OEP -------------------------------------------------------------------
    def test_oep_landing(self):
        if not PE.is_file():
            self.skipTest("unpacked .pe absent")
        import pefile
        pe = pefile.PE(str(PE))
        self.assertEqual(pe.OPTIONAL_HEADER.AddressOfEntryPoint, OEP_RVA)
        sec = pe.get_section_by_rva(OEP_RVA)
        self.assertTrue(sec.Name.rstrip(b"\x00") == b"CODE", "OEP not in CODE")
        img = _image()
        self.assertNotEqual(img[OEP_VA - IB], 0x00, "OEP byte is 0x00 (not code)")

        # static side: the packed stub computes the same OEP.
        if PACKED.is_file():
            self.assertEqual(_sha256(PACKED), SRC_SHA256, "packed EXE drifted")
            raw = PACKED.read_bytes()
            pk = pefile.PE(data=raw)
            s = pk.get_section_by_rva(0x52839A - IB)
            off = s.PointerToRawData + ((0x52839A - IB) - s.VirtualAddress)
            self.assertEqual(raw[off:off + 5], bytes.fromhex("b8bc8a0e00"),
                             "stub epilogue no longer loads OEP RVA 0xe8abc")
            off2 = s.PointerToRawData + ((0x5283BA - IB) - s.VirtualAddress)
            self.assertEqual(raw[off2], 0x68, "no `push imm32` at 0x5283ba")
            self.assertEqual(raw[off2 + 5], 0xC3, "no `ret` at 0x5283bf")

    # ---- section entropy collapse from RAW bytes (dump legitimacy) -------------
    def test_section_entropy_collapse_from_raw_bytes(self):
        """Recompute packed/unpacked section entropy from raw bytes and assert the
        collapse. This turns the single most load-bearing dump-legitimacy claim
        (05_unpacking.md §4, evidence 60) from a document grep into a raw-byte test
        that would catch any regenerated dump whose entropy no longer collapses."""
        import pefile
        if not PACKED.is_file() or not (MEM.is_file() or PE.is_file()):
            self.skipTest("packed or unpacked image absent")

        raw = PACKED.read_bytes()
        img_file = MEM if MEM.is_file() else PE
        img = img_file.read_bytes()  # offset == RVA for both dumps
        pk = pefile.PE(data=raw)
        up = pefile.PE(str(img_file))

        def sec(pe, name):
            return next(s for s in pe.sections if s.Name.rstrip(b"\x00") == name.encode())

        # packed column: entropy over the PACKED section's on-disk raw bytes
        # (SizeOfRawData). unpacked column: entropy over the recovered section's
        # VirtualSize bytes (== SizeOfRawData in the normalised .pe, offset == RVA).
        expect_packed = {"CODE": 7.9994, "DATA": 7.9804, ".idata": 7.7413, ".rsrc": 7.3592}
        expect_unpacked = {"CODE": 6.5643, "DATA": 6.5750, ".idata": 4.5917,
                           ".rdata": 0.0340, ".rsrc": 4.7053}

        for name, want in expect_packed.items():
            s = sec(pk, name)
            got = _entropy(raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
            self.assertAlmostEqual(got, want, places=3, msg=f"packed entropy {name}")

        for name, want in expect_unpacked.items():
            s = sec(up, name)
            got = _entropy(img[s.VirtualAddress:s.VirtualAddress + s.Misc_VirtualSize])
            self.assertAlmostEqual(got, want, places=3, msg=f"unpacked entropy {name}")

        # the collapse itself is the legitimacy signal: high-entropy sections fall
        # well over one bit/byte from packed to unpacked.
        for name in ("CODE", "DATA", ".idata", ".rsrc"):
            sp, su = sec(pk, name), sec(up, name)
            packed = _entropy(raw[sp.PointerToRawData:sp.PointerToRawData + sp.SizeOfRawData])
            unpacked = _entropy(img[su.VirtualAddress:su.VirtualAddress + su.Misc_VirtualSize])
            self.assertGreater(packed - unpacked, 1.0, f"{name} entropy did not collapse")

    # ---- stub epilogue + aPLib block table from RAW bytes ---------------------
    def test_stub_provenance_from_raw_bytes(self):
        import pefile
        if not PACKED.is_file():
            self.skipTest("packed image absent")
        raw = PACKED.read_bytes()
        pk = pefile.PE(data=raw)
        aspack = next(s for s in pk.sections if b"aspack" in s.Name)

        def foff(va):
            rva = va - IB
            return aspack.PointerToRawData + (rva - aspack.VirtualAddress)

        # stub epilogue loads OEP RVA 0xe8abc and hands it to its own push imm32; ret
        self.assertEqual(raw[foff(0x52839A):foff(0x52839A) + 5], bytes.fromhex("b8bc8a0e00"))
        self.assertEqual(raw[foff(0x5283BA)], 0x68, "no `push imm32` at 0x5283ba")
        self.assertEqual(raw[foff(0x5283BF)], 0xC3, "no `ret` at 0x5283bf")

        # aPLib block table at VA 0x52857C: dest RVA + uncompressed size, 4 live entries
        entries = [struct.unpack_from("<II", raw, foff(0x52857C) + 8 * i) for i in range(4)]
        self.assertEqual(entries, [(0x1000, 0xE7C00), (0xE9000, 0xB800),
                                   (0xF9000, 0x2C00), (0x10F9D4, 0x1822C)])

    # ---- crypto tables from RAW bytes -----------------------------------------
    def test_crypto_tables_from_raw_bytes(self):
        img = _image()
        if img is None:
            self.skipTest("unpacked image absent")

        def at(va, n):
            return img[va - IB: va - IB + n]

        sbox, rsbox = C.aes_sboxes()
        p, s = C.blowfish_tables()
        q0, q1 = C.twofish_q0(), C.twofish_q1()
        bf_full = b"".join(struct.pack("<I", x) for x in p) + b"".join(
            b"".join(struct.pack("<I", x) for x in blk) for blk in s)

        checks = {
            "AES forward S-box @0x4edad0": (0x4EDAD0, sbox),
            "AES inverse S-box @0x4efbd0": (0x4EFBD0, rsbox),
            "Blowfish P-array @0x4f27c8": (0x4F27C8, b"".join(struct.pack("<I", x) for x in p)),
            "Blowfish S-box0 @0x4f2810": (0x4F2810, b"".join(struct.pack("<I", x) for x in s[0])),
            "Blowfish P+4 S-boxes @0x4f27c8": (0x4F27C8, bf_full),
            "Twofish q0 @0x4f25c8": (0x4F25C8, q0),
            "Twofish q1 @0x4f26c8": (0x4F26C8, q1),
            "CAST-128 S-box1 prefix @0x4ebad0": (
                0x4EBAD0, struct.pack("<4I", 0x30FB40D4, 0x9FA0FF0B, 0x6BECCD2F, 0x3F258C7A)),
        }
        for name, (va, expect) in checks.items():
            self.assertEqual(at(va, len(expect)), expect, name)

        self.assertTrue(at(0x4E7A18, 16) == b"OMZIFF MAIN FILE", "marker missing")
        self.assertIn(b"Omziff v3.3", at(0x4E7BD8, 96))

    def test_crypto_negative_scans_from_raw_bytes(self):
        img = _image()
        if img is None:
            self.skipTest("unpacked image absent")

        def words(ws):
            return b"".join(struct.pack("<I", w) for w in ws)

        must_be_absent = {
            "MD5 sine table": words(C.md5_sine()[:8]),
            "SHA-256 K": words(C.sha256_k()[:8]),
            "MD5 initial state": words([0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]),
            "SHA-1 initial state": words([0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]),
            "SHA-256 initial state": words([0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A]),
            "RC5/RC6 P-constant chain": words([0xB7E15163, 0x5618CB1C, 0xF45044D5, 0x9287BE8E]),
        }
        for name, pat in must_be_absent.items():
            self.assertEqual(img.find(pat), -1, f"{name} unexpectedly present (scan drift)")

    # ---- JSON evidence consistency (drift guard) -------------------------------
    def test_crypto_hits_json_consistency(self):
        if not HITS.is_file():
            self.skipTest("crypto_hits.json absent")
        doc = json.loads(HITS.read_text())
        by_name = {t["table"]: t for t in doc["tables"]}
        expect = {
            "Blowfish P-array only": ("0x4f27c8", 18, 18),
            "Blowfish S-box 0": ("0x4f2810", 256, 256),
            "Blowfish P-array + S-boxes (pi digits)": ("0x4f27c8", 1042, 1042),
            "AES/Rijndael forward S-box": ("0x4edad0", 256, 256),
            "AES/Rijndael inverse S-box": ("0x4efbd0", 256, 256),
            "Twofish q0 permutation": ("0x4f25c8", 256, 256),
            "Twofish q1 permutation": ("0x4f26c8", 256, 256),
            "CAST-128 S-box 1 (prefix, 6 published words)": ("0x4ebad0", 6, 6),
        }
        for name, (va, matched, total) in expect.items():
            self.assertIn(name, by_name)
            hits = by_name[name]["hits"]
            self.assertTrue(hits, name)
            self.assertEqual(hits[0]["va"], va, name)
            self.assertEqual(hits[0]["matched_units"], matched, name)
            self.assertEqual(hits[0]["units_total"], total, name)
        for name in ("MD5 sine table T", "SHA-256 K constants", "RC5/RC6 P-constant chain"):
            self.assertEqual(by_name[name]["hits"], [], f"{name} now claims a hit")

    # ---- numbered evidence files ----------------------------------------------
    def test_evidence_files_present_and_anchored(self):
        anchors = {
            "58_unpack_run.txt": ["oep_va                 0x4e8abc", MEM_SHA256, "API calls serviced by synthetic thunks: 495"],
            "59_oep_proof.txt": ["0x65F9A", "mov eax, 0xe8abc", "dest_rva=0x00001000"],
            "60_sections_entropy.txt": ["CODE", "6.5643", "4.7053"],
            "61_imports_recovered.txt": ["modules=10 functions=473"],
            "62_crypto_identification.txt": ["HIT va=0x4edad0", "HIT va=0x4f27c8", "NO HIT"],
            "63_feature_strings.txt": ["OMZIFF MAIN FILE", "omziff v3.3"],
            "64_dfm_main_form.txt": ["Parser consumed 48197/48197 bytes", "TForm1"],
            "65_split_join_code.txt": ["0x4e7a18", "OMZIFF MAIN FILE"],
            "66_packageinfo_units.txt": ["DCPcrypt", "Unit1"],
            "67_config_ini.txt": ["[settings]", "Section='settings'"],
        }
        for fname, needles in anchors.items():
            p = EV / fname
            self.assertTrue(p.is_file(), fname)
            text = p.read_text()
            self.assertTrue(text.strip(), fname)
            for n in needles:
                self.assertIn(n, text, f"{fname}: missing anchor {n!r}")

    # ---- feature matrix invariants --------------------------------------------
    def test_feature_matrix_invariants(self):
        text = (ROOT / "docs/feature_matrix.md").read_text()
        # Phase 3 retired the Phase 1/2 placeholder literal; it must be gone.
        self.assertNotIn("needs Phase 2 RE", text)
        # the two-new-literals convention is documented in the header
        head = "\n".join(text.splitlines()[:20])
        for ph in PLACEHOLDERS:
            self.assertIn(ph, head, f"placeholder convention not stated in header: {ph!r}")
        self.assertIn("deliberate", head.lower())

        rows = [ln for ln in text.splitlines() if ln.startswith("| ")][2:]
        self.assertEqual(len(rows), 33, "feature matrix row count changed")
        names = []
        for row in rows:
            cells = [c.strip() for c in row.strip("|").split("|")]
            self.assertEqual(len(cells), 10, row[:60])
            self.assertTrue(all(cells), row[:60])
            cls = cells[-1]
            if cls not in PLACEHOLDERS:
                self.assertRegex(cls, r"^[A-E]\b", f"classification not A-E/placeholder: {cls!r}")
                self.assertNotIn(cells[1], PLACEHOLDERS,
                                 "A-E assigned but evidence cell is a placeholder")
            names.append(cells[0])
        expected = ["File encryption", "File decryption", "Multiple encryption algorithms",
                    "Random password generation", "File shredding", "File splitting",
                    "File merging", "File hashing", "Random-number generation",
                    "Decoy-file generation", "File appending", "Portable application operation"]
        self.assertEqual(names[:12], expected)
        # every local link in the matrix resolves
        for dest in re.findall(r"\]\(([^)]+)\)", text):
            if "://" not in dest:
                self.assertTrue((ROOT / "docs" / dest.split("#")[0]).exists(), dest)

    # ---- honesty notes ---------------------------------------------------------
    def test_security_and_progress_notes(self):
        sec = (ROOT / "SECURITY.md").read_text().lower()
        self.assertIn("no mode", sec)
        self.assertIn("unestablished", sec)
        for name, needles in {
            "PROGRESS.md": ["0xe95c8", "0x4e8abc", ".oss"],
            "TASKS.md": ["0xe95c8", "no execution"],
        }.items():
            text = (ROOT / name).read_text()
            for n in needles:
                self.assertIn(n, text.lower(), f"{name}: missing {n!r}")


if __name__ == "__main__":
    print("Command: .venv/bin/python tests/verify_phase2.py", flush=True)
    print("Scope: raw-image + evidence + document invariants only; no Windows execution, "
          "no cipher round-trip, no compatibility claim.", flush=True)
    print("numbered_phase2_evidence_files=" +
          str(len(list(EV.glob("6[0-7]_*.txt"))) + len(list(EV.glob("5[89]_*.txt")))), flush=True)
    unittest.main(verbosity=2)
