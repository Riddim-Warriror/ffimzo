#!/usr/bin/env python3
"""WO32a — roll the gate transcripts up into summary.json.

Reads the per-command files written by run-gates.sh in this directory and writes
summary.json. Re-runnable on its own:

    python3 docs/security/evidence/wo32a/summarize.py
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
E = Path(__file__).resolve().parent


def counts(text):
    rows = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored;", text)
    return [sum(int(r[i]) for r in rows) for i in range(3)], len(rows)


def exit_code(name):
    m = re.search(r"EXIT_CODE=(\d+)", (E / f"{name}.txt").read_text(errors="replace"))
    return int(m.group(1)) if m else None


def version(text, pattern):
    m = re.search(pattern, text, re.M)
    return m.group(0) if m else None


ct = (E / "cargo-test.txt").read_text(errors="replace")
(p, f, i), targets = counts(ct)
tc = (E / "toolchain.txt").read_text()
data = (ROOT / "target/release/omziff").read_bytes()

summary = {
    "toolchain": {
        "cargo": version(tc, r"^cargo 1\.99\S* \(.*\)$"),
        "rustc": version(tc, r"^rustc 1\.99\S* \(.*\)$"),
        "clippy": version(tc, r"^clippy 0\.1\.\S+ \(.*\)$"),
        "cargo_home": "target/wo24-cargo",
        "system_cargo": "1.85.1 (refuses the workspace; see system-compiler-build.txt)",
    },
    "tests": {"passed": p, "failed": f, "ignored": i, "targets": targets},
    "release": {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
    "exits": {n: exit_code(n) for n in [
        "cargo-test", "cargo-test-ignored", "cargo-fmt", "cargo-clippy",
        "cargo-build-release", "cargo-build-debug", "cli-acceptance",
        "cli-acceptance-release", "interop-aes256gcm", "interop-xchacha20poly1305",
    ]},
    "fixtures": {
        "count": len([x for x in (E / "fixtures.sha256").read_text().splitlines() if x.strip()]),
        "manifest_verifies": exit_code("fixtures.sha256.verify") == 0,
    },
    "wo31_manifest_defect": {
        "reproduced": exit_code("wo31-manifest-defect") == 1,
        "stale_row": "crates/omziff-files/src/randbytes.rs",
        "recorded": "1d8b22f99d4fc5ba551d1cb5f4f4800ff837a770f2f5970902fa0cc16506c1a6",
        "head_actual": hashlib.sha256(
            (ROOT / "crates/omziff-files/src/randbytes.rs").read_bytes()).hexdigest(),
    },
}
(E / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
