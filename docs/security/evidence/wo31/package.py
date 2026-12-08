#!/usr/bin/env python3
"""Repackage current dist PEs deterministically; no Windows execution."""
from pathlib import Path
import hashlib
import json
import zipfile

ROOT = Path(__file__).resolve().parents[4]
DIST = ROOT / 'dist'
E = Path(__file__).resolve().parent
NAME = 'omziff-0.1.0-x86_64-msvc-portable'
EXES = ['omziff-cli-x86_64-msvc.exe', 'omziff-gui-x86_64-msvc.exe', 'omziff-cli-x86_64-gnu.exe']

def digest(data):
    return hashlib.sha256(data).hexdigest()

inventory = {}
for name in EXES:
    data = (DIST / name).read_bytes()
    offset = data.find(b'randbytes')
    assert offset >= 0, f'{name}: stale image lacks randbytes'
    inventory[name] = dict(size=len(data), sha256=digest(data), randbytes_offset=offset)
lines = [f'{inventory[name]["sha256"]}  {name}\n' for name in EXES]
(DIST / 'SHA256SUMS').write_text(''.join(lines))
contents = {name: (DIST / name).read_bytes() for name in EXES[:2]}
contents.update({name: (DIST / name).read_bytes() for name in ['README-PORTABLE.txt', 'LICENCE-NOTICE.txt']})
contents['SHA256SUMS'] = ''.join(lines[:2]).encode()
# Fixed metadata and entry order. No source paths, timestamps or machine extras.
with zipfile.ZipFile(DIST / f'{NAME}.zip', 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for name, data in sorted(contents.items()):
        info = zipfile.ZipInfo(f'{NAME}/{name}', date_time=(2026, 11, 4, 0, 0, 0))
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, data, compresslevel=9)
zip_data = (DIST / f'{NAME}.zip').read_bytes()
inventory[f'{NAME}.zip'] = dict(size=len(zip_data), sha256=digest(zip_data))
(DIST / 'SHA256SUMS.zip').write_text(f'{digest(zip_data)}  {NAME}.zip\n')
(E / 'artifacts.json').write_text(json.dumps(inventory, indent=2) + '\n')
print(json.dumps(inventory, indent=2))
