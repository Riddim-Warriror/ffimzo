#!/usr/bin/env python3
"""WO32a — attempt to reconstruct the WO31 manifest's intermediate randbytes.rs.

The WO31 `build-inputs.sha256` row for `crates/omziff-files/src/randbytes.rs`
records 1d8b22f9…, which matches neither the previous commit (40afeb8,
49a061ee…) nor the final one (b382792/HEAD, 6a809f64…). This script tests the
strongest reconstructible hypothesis: that the recorded state is the 40afeb8
blob with some *subset* of the five 40afeb8->b382792 diff hunks applied (i.e. a
partially-saved edit). It enumerates all 2^5 = 32 subsets.

Result on this tree: no subset matches, and the blob is not in the object
database — so the intermediate content is not recoverable from the repository.

    python3 docs/security/evidence/wo32a/reconstruct-wo31-randbytes.py
"""
import hashlib
import re
import subprocess

ROOT = "<repo>"
TARGET = "1d8b22f99d4fc5ba551d1cb5f4f4800ff837a770f2f5970902fa0cc16506c1a6"
PATH_ = "crates/omziff-files/src/randbytes.rs"


def blob(rev):
    return subprocess.run(["git", "-C", ROOT, "show", f"{rev}:{PATH_}"],
                          capture_output=True).stdout


a = blob("40afeb8")
b = blob("b382792")
print("A(40afeb8)=%s" % hashlib.sha256(a).hexdigest())
print("B(b382792)=%s" % hashlib.sha256(b).hexdigest())
print("TARGET     =%s" % TARGET)

diff = subprocess.run(["git", "-C", ROOT, "diff", "40afeb8", "b382792", "--", PATH_],
                      capture_output=True, text=True).stdout
hunks = []
cur = None
for ln in diff.split("\n"):
    m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", ln)
    if m:
        if cur:
            hunks.append(cur)
        cur = {"oh": int(m.group(1)),
               "ol": int(m.group(2)) if m.group(2) else 1,
               "lines": []}
    elif cur is not None and ln and ln[0] in " +-":
        cur["lines"].append(ln)
if cur:
    hunks.append(cur)
print("num hunks:", len(hunks))

A = a.decode(errors="surrogateescape").split("\n")
found = None
for mask in range(1 << len(hunks)):
    out = []
    ai = 0
    for i, h in enumerate(hunks):
        start = h["oh"] - 1
        out.extend(A[ai:start])
        if (mask >> i) & 1:
            for line in h["lines"]:
                if line[0] in " +":
                    out.append(line[1:])
            ai = start + h["ol"]
        else:
            out.extend(A[ai:start + h["ol"]])
            ai = start + h["ol"]
    out.extend(A[ai:])
    cand = "\n".join(out).encode(errors="surrogateescape")
    if hashlib.sha256(cand).hexdigest() == TARGET:
        found = mask
        print("MATCH mask=%s" % bin(mask))
print("found:", found)
