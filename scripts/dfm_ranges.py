#!/usr/bin/env python3
"""Re-extract the two cited spin-edit ranges from the static memory image."""
import hashlib
import json
from pathlib import Path

from dfm_parse import load

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "vendor/omziff/analysis/Omziff.unpacked.mem"
root, used, total = load(SOURCE, 0x11BC78, 48197)
assert used == total == 48197
print("$ env -u PYTHONPATH .venv/bin/python scripts/dfm_ranges.py")
print(f"source: {SOURCE.relative_to(ROOT)}")
print(f"sha256: {hashlib.sha256(SOURCE.read_bytes()).hexdigest()}")
print(f"resource 10/TFORM1/0: offset 0x11bc78; parsed {used}/{total} bytes")


def walk(node):
    if node["name"] in ("SpinEdit1", "SpinEdit2"):
        print(json.dumps({key: node[key] for key in ("class", "name", "props")}, indent=2))
    for child in node["children"]:
        walk(child)


walk(root)
