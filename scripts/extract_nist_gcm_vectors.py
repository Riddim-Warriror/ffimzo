#!/usr/bin/env python3
"""Extract specific NIST CAVP AES-GCM (256-bit) known-answer vectors.

Source: NIST CAVP, "GCM Test Vectors", gcmtestvectors.zip ->
        gcmEncryptExtIV256.rsp
        https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes
        (retrieved 2026-11-04)

Read-only: prints the selected records as JSON so the chosen values can be
transcribed straight into the Rust test file. No project state is written.
"""
import json
import re
import sys

PATH = sys.argv[1] if len(sys.argv) > 1 else "gcm/gcmEncryptExtIV256.rsp"


def parse(path):
    records = []
    cur: dict = {}
    header: dict = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                k, _, v = line[1:-1].partition("=")
                header[k.strip()] = v.strip()
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                k = k.strip()
                v = v.strip()
                if k == "Count":
                    if cur:
                        records.append({**header, **cur})
                    cur = {"Count": int(v)}
                else:
                    cur[k] = v
    if cur:
        records.append({**header, **cur})
    return records


def length(hexstr):
    return len(hexstr) // 2 if hexstr else 0


def main():
    recs = parse(PATH)
    print(f"# parsed {len(recs)} records", file=sys.stderr)
    # Group by (PTlen, AADlen)
    wanted = []
    # One empty-message vector, one 128-bit PT + 128-bit AAD vector,
    # one larger (multiple-block) PT with AAD.
    sel = {}
    for r in recs:
        pt = length(r.get("PT", ""))
        aad = length(r.get("AAD", ""))
        key = (pt, aad)
        tag = length(r.get("Tag", ""))
        if tag != 16:
            continue
        # pick small deterministic examples
        if key == (0, 0) and "empty" not in sel:
            sel["empty"] = r
        if key == (16, 16) and "p16a16" not in sel:
            sel["p16a16"] = r
        if pt == 64 and aad == 16 and "p64a16" not in sel:
            sel["p64a16"] = r
    out = {}
    for name, r in sel.items():
        out[name] = {
            "count": r["Count"],
            "key": r.get("Key", ""),
            "iv": r.get("IV", ""),
            "pt": r.get("PT", ""),
            "aad": r.get("AAD", ""),
            "ct": r.get("CT", ""),
            "tag": r.get("Tag", ""),
            "ptlen": r.get("PTlen"),
            "aadlen": r.get("AADlen"),
        }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
