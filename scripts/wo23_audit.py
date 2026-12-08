#!/usr/bin/env python3
"""Record cargo audit text + machine-readable findings against one DB revision.

Install cargo-audit into target/wo23-tools first, and clone RustSec/advisory-db
into target/wo23-advisory-db. Select the Rust toolchain explicitly on PATH.
No advisory ignore flags or target filters are applied.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs/security/evidence/audit"
env = os.environ.copy()
env.update(CARGO_HOME=str(ROOT / "target/wo23-cargo"), TMPDIR=str(ROOT / "target/wo23-tmp"),
           PATH=str(ROOT / "target/wo23-tools/bin") + os.pathsep + env["PATH"], CARGO_TERM_COLOR="never")
OUT.mkdir(parents=True, exist_ok=True)
db = ROOT / "target/wo23-advisory-db"
# The preceding clone is the network update; both reports scan that exact revision.
revision = subprocess.check_output(["git", "-C", str(db), "rev-parse", "HEAD"], text=True).strip()
version = subprocess.check_output(["cargo", "audit", "--version"], env=env, text=True).strip()
command = ["cargo", "audit", "--db", str(db), "--no-fetch", "--file", "Cargo.lock", "--color", "never"]
result = subprocess.run(command, cwd=ROOT, env=env, text=True,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
record = (f"UTC={datetime.datetime.now(datetime.timezone.utc).isoformat()}\n"
          f"{version}\nRustSec database: https://github.com/RustSec/advisory-db.git\n"
          f"Freshly cloned database revision: {revision}\n"
          f"Cargo.lock SHA256: {hashlib.sha256((ROOT / 'Cargo.lock').read_bytes()).hexdigest()}\n"
          f"$ {shlex.join(command)}\n{result.stdout}\nEXIT_CODE={result.returncode}\n")
(OUT / "cargo-audit.txt").write_text(record)
print(record)
json_command = command + ["--format", "json"]
raw = subprocess.run(json_command, cwd=ROOT, env=env, text=True,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
(OUT / "cargo-audit.json").write_text(raw.stdout)
(OUT / "cargo-audit-json-stderr.txt").write_text(raw.stderr + f"\nEXIT_CODE={raw.returncode}\n")
report = json.loads(raw.stdout)
assert raw.returncode == result.returncode
print(json.dumps({"vulnerabilities": report.get("vulnerabilities"),
                  "warnings": report.get("warnings")}, indent=2))
# An advisory exit is a finding to triage, not an installation/runtime failure.
if result.returncode not in (0, 1):
    raise SystemExit(result.returncode)
