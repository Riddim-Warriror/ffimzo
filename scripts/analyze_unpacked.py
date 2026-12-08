#!/usr/bin/env python3
"""Post-unpacking static mining: strings, resources, API name strings, form properties.

Writes:
  analysis/strings.txt          printable runs (ASCII + UTF-16LE) with VA
  analysis/resources.json       resource inventory of the recovered image
  analysis/imports.json         recovered API name strings (module -> function names)
  analysis/dfm_main.json        recovered TForm1 object tree (Delphi DFM)
  analysis/findings.json        curated feature/format evidence
"""
import json
import re
import struct
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
import dfm_parse

MEM = "vendor/omziff/analysis/Omziff.unpacked.mem"
IB = 0x400000
mem = open(MEM, "rb").read()
out = {}

# ---- strings ---------------------------------------------------------------------
rows = []
for m in re.finditer(rb"[ -~]{5,}", mem):
    rows.append({"va": hex(IB + m.start()), "enc": "ascii", "s": m.group().decode("latin1")})
for m in re.finditer(rb"(?:[ -~]\x00){5,}", mem):
    rows.append({"va": hex(IB + m.start()), "enc": "utf16le",
                 "s": m.group().decode("utf-16-le")})
with open("vendor/omziff/analysis/strings.txt", "w") as f:
    for r in rows:
        f.write("%-10s %-8s %s\n" % (r["va"], r["enc"], r["s"]))
out["strings_total"] = len(rows)

# ---- curated feature/format evidence ---------------------------------------------
PATTERNS = {
    "file_extension": r"\.[a-z]{2,4}\b",
    "ini_or_registry": r"(?i)(\.ini|regkey|inifile|software\\|settings)",
    "error_message": r"(?i)(error|cannot|failed|invalid|unable|not found|wrong)",
    "algorithm_name": r"(?i)(blowfish|cast128|cast-128|gost|idea|misty|rijndael|aes|twofish|haval|ripemd|sha1|sha-1|md5|crc)",
    "hash_or_digest": r"(?i)(hash|digest|checksum)",
    "split_join": r"(?i)(split|join|merge|rejoin|segment|\.oss|\.omf)",
    "shred": r"(?i)(shred|wipe|dod|5220|overwrite|pass)",
    "decoy_append": r"(?i)(decoy|append|dummy)",
    "magic_or_marker": r"(?i)(omziff|xtort)",
}
curated = {}
for name, pat in PATTERNS.items():
    hits = [r for r in rows if re.search(pat, r["s"])]
    curated[name] = hits[:200]
out["curated_counts"] = {k: len(v) for k, v in curated.items()}
with open("vendor/omziff/analysis/findings.json", "w") as f:
    json.dump(curated, f, indent=1)

# ---- resources of the recovered image --------------------------------------------
import pefile
pe = pefile.PE("vendor/omziff/analysis/Omziff.unpacked.pe")
res = []


def walk(d, path=""):
    for e in d.entries:
        nm = e.name.decode() if e.name else ("ID%d" % e.id)
        if hasattr(e, "directory"):
            walk(e.directory, path + "/" + nm)
        else:
            res.append({"path": path + "/" + nm, "rva": hex(e.data.struct.OffsetToData),
                        "size": e.data.struct.Size})


walk(pe.DIRECTORY_ENTRY_RESOURCE)
json.dump(res, open("vendor/omziff/analysis/resources.json", "w"), indent=1)
out["resources"] = len(res)

# ---- RT_STRING blocks (the application's own UI strings) -------------------------
rt_string = {}
for e in pe.DIRECTORY_ENTRY_RESOURCE.entries:
    if e.id != 6:
        continue
    for b in e.directory.entries:
        rva = b.directory.entries[0].data.struct.OffsetToData
        size = b.directory.entries[0].data.struct.Size
        blob = mem[rva:rva + size]
        p, strings = 0, []
        while p + 2 <= len(blob):
            n = struct.unpack_from("<H", blob, p)[0]
            p += 2
            s = blob[p:p + 2 * n].decode("utf-16-le", "replace")
            p += 2 * n
            strings.append(s)
        # block id 4066 -> string ids 4066*16 .. 4066*16+15
        for i, s in enumerate(strings):
            if s:
                rt_string[b.id * 16 + i] = s
json.dump(rt_string, open("vendor/omziff/analysis/rt_strings.json", "w"), indent=1, sort_keys=True)
out["rt_strings"] = len(rt_string)

# ---- recovered API name strings (dynamically resolved; not an import table) -------
import collections
text = open("vendor/omziff/analysis/strings.txt").read()
imports = collections.OrderedDict()
cur = None
for line in open("vendor/omziff/analysis/strings.txt"):
    parts = line.rstrip("\n").split(" ", 2)
    if len(parts) < 3:
        continue
    va, enc, s = parts
    if not va.startswith("0x4f9") and not va.startswith("0x4fa") and not va.startswith("0x4fb"):
        continue
    if s.endswith(".dll"):
        cur = s
        imports.setdefault(cur, [])
    elif cur:
        imports[cur].append(s)
json.dump(imports, open("vendor/omziff/analysis/imports.json", "w"), indent=1)
out["import_modules"] = len(imports)
out["import_functions"] = sum(len(v) for v in imports.values())

# ---- main form -------------------------------------------------------------------
root, used, total = dfm_parse.load(MEM, 0x11BC78, 48197)
json.dump(root, open("vendor/omziff/analysis/dfm_main.json", "w"), indent=1)
out["dfm_bytes_consumed"] = [used, total]
classes = collections.Counter()


def walk_objs(o):
    classes[o["class"]] += 1
    for c in o["children"]:
        walk_objs(c)


walk_objs(root)
out["dfm_classes"] = dict(classes)

# interesting form properties
interesting = {}


def grab(o):
    if o["name"] in ("CAlgorithmCBx", "HAlgorithmCBx", "PJWdwState1", "OpenDlg", "SaveDlg",
                     "OpenDialog1", "SaveDialog1", "FSRadioGroup1", "DCP_blowfish1",
                     "DCP_rijndael1", "DCP_haval1", "JvRunDialog1", "SpinEdit1", "SpinEdit2"):
        interesting[o["name"]] = {"class": o["class"], "props": o["props"]}
    for c in o["children"]:
        grab(c)


grab(root)
json.dump(interesting, open("vendor/omziff/analysis/dfm_props.json", "w"), indent=1)
out["dfm_props"] = list(interesting)

json.dump(out, open("vendor/omziff/analysis/analysis_summary.json", "w"), indent=1)
print(json.dumps(out, indent=1))
