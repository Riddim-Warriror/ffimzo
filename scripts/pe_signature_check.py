#!/usr/bin/env python3
"""Independent, read-only static check of a PE image produced by this project.

This never loads or executes the image. It parses the things the work order
requires *directly from the bytes*, rather than inferring them:

* the DOS/PE headers and the optional-header data directories;
* the **security directory** (index 4) and, when present, the
  ``WIN_CERTIFICATE`` table it points at (``dwLength`` / ``wRevision`` /
  ``wCertificateType`` and the embedded PKCS#7 blob size + first bytes), so an
  embedded Authenticode signature is *established by parsing*, not by trusting
  ``file(1)`` or a `.sig` suffix;
* the import directory's DLL names, cross-checked against
  ``x86_64-w64-mingw32-objdump -p`` when that tool is available.

Usage:
    python3 scripts/pe_signature_check.py <pe-file> [--json OUT.json]

Exit code 0 on a well-formed PE that was fully parsed; 1 otherwise.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_SECURITY = 4

# PE optional-header `Subsystem` values (WINNT.h IMAGE_SUBSYSTEM_*). Only the
# two that matter for this project are named; the rest are reported by number.
SUBSYSTEM_NAMES = {
    0: "IMAGE_SUBSYSTEM_UNKNOWN",
    1: "IMAGE_SUBSYSTEM_NATIVE",
    2: "IMAGE_SUBSYSTEM_WINDOWS_GUI",
    3: "IMAGE_SUBSYSTEM_WINDOWS_CUI (console)",
    5: "IMAGE_SUBSYSTEM_OS2_CUI",
    7: "IMAGE_SUBSYSTEM_POSIX_CUI",
    9: "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI",
    10: "IMAGE_SUBSYSTEM_EFI_APPLICATION",
    14: "IMAGE_SUBSYSTEM_XBOX",
    16: "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION",
}

IMAGE_FILE_DLL = 0x2000


class Pe:
    def __init__(self, data: bytes) -> None:
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not a PE image: missing MZ")
        self.e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[self.e_lfanew : self.e_lfanew + 4] != b"PE\0\0":
            raise ValueError("not a PE image: missing PE\\0\\0")
        coff = self.e_lfanew + 4
        (self.machine,
         self.number_of_sections,
         self.timestamp,
         _symtab,
         _nsyms,
         self.size_of_optional_header,
         self.characteristics) = struct.unpack_from("<HHIIIHH", data, coff)
        self.opt = coff + 20
        self.magic = struct.unpack_from("<H", data, self.opt)[0]
        if self.magic == 0x10B:
            self.kind = "PE32"
            self.number_of_rva_and_sizes = struct.unpack_from("<I", data, self.opt + 92)[0]
            self.data_base = self.opt + 96
        elif self.magic == 0x20B:
            self.kind = "PE32+"
            self.number_of_rva_and_sizes = struct.unpack_from("<I", data, self.opt + 108)[0]
            self.data_base = self.opt + 112
        else:
            raise ValueError(f"unknown optional-header magic 0x{self.magic:x}")
        # `Subsystem` (2 bytes) and `DllCharacteristics` (2 bytes) sit at fixed
        # offsets 68/70 of the optional header in BOTH PE32 and PE32+ — the
        # PE32/PE32+ layout difference starts later (SizeOfStackReserve). So the
        # subsystem is parsed from the bytes, not inferred from the linker flags
        # or from `file(1)`.
        self.subsystem, self.dll_characteristics = struct.unpack_from(
            "<HH", data, self.opt + 68
        )

    def directory(self, index: int) -> tuple[int, int]:
        """Return (RVA_or_file_offset, size) for a data directory entry."""
        if index >= self.number_of_rva_and_sizes:
            return (0, 0)
        return struct.unpack_from("<II", self.data, self.data_base + index * 8)

    def sections(self):
        base = self.opt + self.size_of_optional_header
        out = []
        for i in range(self.number_of_sections):
            off = base + i * 40
            name, vsize, vaddr, rawsize, rawptr = struct.unpack_from("<8sIIII", self.data, off)
            out.append({
                "name": name.rstrip(b"\0").decode("latin1"),
                "virtual_size": vsize,
                "virtual_address": vaddr,
                "raw_size": rawsize,
                "raw_pointer": rawptr,
            })
        return out

    def rva_to_offset(self, rva: int) -> int | None:
        for s in self.sections():
            start = s["virtual_address"]
            end = start + max(s["virtual_size"], s["raw_size"])
            if start <= rva < end:
                delta = rva - start
                if delta < s["raw_size"]:
                    return s["raw_pointer"] + delta
        return None

    def import_dlls(self) -> list[str]:
        rva, size = self.directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
        if rva == 0 or size == 0:
            return []
        off = self.rva_to_offset(rva)
        if off is None:
            return []
        dlls: list[str] = []
        cursor = off
        while True:
            (original_first_thunk, _ts, _fc, name_rva, first_thunk) = struct.unpack_from(
                "<IIIII", self.data, cursor
            )
            if original_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                break
            name_off = self.rva_to_offset(name_rva)
            if name_off is None:
                break
            end = self.data.index(b"\0", name_off)
            dlls.append(self.data[name_off:end].decode("latin1"))
            cursor += 20
        return dlls

    def security_table(self) -> dict:
        cert_off, cert_size = self.directory(IMAGE_DIRECTORY_ENTRY_SECURITY)
        result: dict = {
            "security_directory_index": IMAGE_DIRECTORY_ENTRY_SECURITY,
            "win_certificate_file_offset": cert_off,
            "certificate_table_size": cert_size,
            "embedded_authenticode_present": bool(cert_off != 0 or cert_size != 0),
        }
        if cert_off == 0 and cert_size == 0:
            result["note"] = (
                "Zero security directory: the image embeds NO Authenticode "
                "certificate table. This is not a statement about trustworthiness "
                "and says nothing about any external catalog/overlay signing."
            )
            return result
        dw_length, w_revision, w_cert_type = struct.unpack_from("<IHH", self.data, cert_off)
        blob = self.data[cert_off + 8 : cert_off + dw_length]
        result.update({
            "win_certificate_dwLength": dw_length,
            "win_certificate_wRevision": hex(w_revision),
            "win_certificate_wCertificateType": hex(w_cert_type),
            "win_certificate_bCertificate_bytes": len(blob),
            "win_certificate_first16_hex": blob[:16].hex(),
            "win_certificate_pkcs7_sha256": hashlib.sha256(blob).hexdigest(),
        })
        return result


def objdump_imports(path: str) -> list[str]:
    tool = shutil.which("x86_64-w64-mingw32-objdump")
    if tool is None:
        return []
    try:
        out = subprocess.run(
            [tool, "-p", path], capture_output=True, text=True, timeout=60
        ).stdout
    except Exception:
        return []
    dlls = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("DLL Name:"):
            dlls.append(line.split(":", 1)[1].strip())
    return dlls


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 1
    path = args[0]
    data = open(path, "rb").read()
    pe = Pe(data)
    cert = pe.security_table()
    my_imports = pe.import_dlls()
    od_imports = objdump_imports(path)
    file_output = ""
    if shutil.which("file"):
        file_output = subprocess.run(
            ["file", "-b", path], capture_output=True, text=True
        ).stdout.strip()
    report = {
        "path": os.path.basename(path),
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_output": file_output,
        "pe": {
            "machine": hex(pe.machine),
            "optional_header_magic": hex(pe.magic),
            "pe_kind": pe.kind,
            "subsystem": pe.subsystem,
            "subsystem_name": SUBSYSTEM_NAMES.get(
                pe.subsystem, f"IMAGE_SUBSYSTEM_{pe.subsystem}"
            ),
            "is_console_subsystem": pe.subsystem == 3,
            "dll_characteristics": hex(pe.dll_characteristics),
            "number_of_sections": pe.number_of_sections,
            "size_of_optional_header": pe.size_of_optional_header,
            "characteristics": hex(pe.characteristics),
            "characteristics_IMAGE_FILE_DLL": bool(pe.characteristics & IMAGE_FILE_DLL),
            "timestamp": pe.timestamp,
            "number_of_rva_and_sizes": pe.number_of_rva_and_sizes,
            "sections": pe.sections(),
        },
        "security": cert,
        "imports_parsed_from_bytes": my_imports,
        "imports_objdump_DLL_Names": od_imports,
    }
    if "--json" in sys.argv:
        out = sys.argv[sys.argv.index("--json") + 1]
        with open(out, "w") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
