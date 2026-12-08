#!/usr/bin/env python3
"""Exercise capture failure through the real script/GUI with a wrong-surface grab.

Capture the real desktop BEFORE launching the GUI, then replay that frame via a
small grim shim. This deterministically reproduces the mapping race; it does not
fabricate app evidence. The private desktop capture stays in ignored target/ and
is deleted when the test ends. Only textual verdicts are committed.
"""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SCRATCH = ROOT / "target/wo23-tmp"
env = os.environ.copy()
env.update(WAYLAND_DISPLAY="wayland-0", XDG_RUNTIME_DIR="/run/user/1000",
           TMPDIR=str(SCRATCH), SHOTS="dark_splitmerge", MAX_TRIES="2", WAIT="1")
with tempfile.TemporaryDirectory(prefix="capture-guard-", dir=SCRATCH) as directory:
    work = Path(directory)
    desktop = work / "desktop.ppm"
    subprocess.run(["grim", "-t", "ppm", str(desktop)], env=env, check=True)
    check = subprocess.run(["python3", "scripts/gui_shot_check.py", "check", str(desktop), "dark"],
                           cwd=ROOT, env=env, text=True, capture_output=True)
    if check.returncode != 1:
        raise SystemExit("Precondition failed: desktop must be a wrong surface; close any ffimzo window")
    shim = work / "grim"
    shim.write_text('#!/bin/sh\ncp -- "$WRONG_SURFACE" "$3"\n')
    shim.chmod(0o700)
    out = work / "output"
    env.update(PATH=str(work) + os.pathsep + env["PATH"], WRONG_SURFACE=str(desktop), OUT=str(out))
    result = subprocess.run(["bash", "scripts/gui_capture.sh"], cwd=ROOT, env=env,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    text = ("$ python3 scripts/verify_capture_guard.py\n" + check.stdout + result.stdout
            + f"\nCAPTURE_EXIT_CODE={result.returncode} (expected 1)\n")
    assert result.returncode == 1, text
    assert "CAPTURE FAIL" in text and "CAPTURE PASS" not in text, text
    assert "refusing to publish a screenshot of the wrong surface" in text, text
    assert not list(out.glob("*.png")), "wrong-surface PNG was published"
    text += "REGRESSION PASS: wrong surface rejected; no PNG published\n"
    (ROOT / "docs/security/evidence/wo23/capture-negative.txt").write_text(text)
    print(text)
