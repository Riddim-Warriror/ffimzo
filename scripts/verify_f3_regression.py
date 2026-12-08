#!/usr/bin/env python3
"""Prove the WO22 headless F3 test fails against actual pre-fix commit be0860c.

Extract the baseline into target/, graft only the new test, then run it with the
same explicit toolchain as the fixed tree. The baseline implementation is not
edited, and the current tree is never swapped/mutated. No display required.
"""
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
BASE = "be0860c"
LOG = ROOT / "docs/security/evidence/wo23/f3-pre-fix.txt"
current = (ROOT / "crates/ffimzo-gui/src/logic.rs").read_text()
start = current.index("    #[test]\n    fn empty_password_is_refused_like_the_cli()")
end = current.index("    #[test]", start + 12)
test = current[start:end].replace("EMPTY_PASSWORD_ERROR", '"password must not be empty"')
env = os.environ.copy()
env.update(CARGO_HOME=str(ROOT / "target/wo23-cargo"),
           CARGO_TARGET_DIR=str(ROOT / "target"),
           CARGO_BUILD_JOBS="2", TMPDIR=str(ROOT / "target/wo23-tmp"))
for key in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
    env.pop(key, None)
with tempfile.TemporaryDirectory(prefix="f3-baseline-", dir=ROOT / "target/wo23-tmp") as directory:
    baseline = Path(directory)
    archive = subprocess.check_output(["git", "archive", BASE], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(baseline, filter="data")
    logic = baseline / "crates/ffimzo-gui/src/logic.rs"
    original = logic.read_text()
    position = original.rindex("}")
    logic.write_text(original[:position] + test + original[position:])
    command = ["cargo", "test", "--locked", "-p", "ffimzo-gui", "--lib",
               "empty_password_is_refused_like_the_cli", "--", "--nocapture"]
    result = subprocess.run(command, cwd=baseline, env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)
    record = (f"BASELINE={BASE}; implementation unchanged; grafted only the F3 test\n"
              + "$ " + " ".join(command) + "\n" + result.stdout
              + f"\nEXIT_CODE={result.returncode} (expected 101)\n")
    LOG.write_text(record)
    print(record)
    assert result.returncode == 101
    assert "an empty password must be refused: JobOutcome" in result.stdout
    assert "test result: FAILED. 0 passed; 1 failed" in result.stdout
print("REGRESSION PROOF PASS: actual pre-fix worker accepted empty-password encryption")
