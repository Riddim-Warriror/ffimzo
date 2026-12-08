#!/usr/bin/env python3
"""Run the WO25 gates serially on explicit Rust >=1.89; keep raw evidence in-repo.

This is the WO24 gate runner plus the two WO25 additions:

* it verifies any cross-compiled Windows PE artifact under ``dist/`` with
  ``scripts/pe_signature_check.py`` (data-directory parse, not inference), and
  records its SHA-256 and size in ``summary.json``;
* it re-runs both-cipher interop on Linux binaries built from the *same tree*
  the cross-compile came from, which is how the "a cross-target build did not
  touch the wire format" claim is proven (the format is untouched if the
  independent Python implementation still reproduces the plaintext).

Set PATH to the chosen toolchain bin directory before invoking this script.
No rustup default change, installation, or mutation of a global Cargo cache.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "docs/security/evidence/wo25"
SCRATCH = ROOT / "target/wo25-tmp"


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(TMPDIR=str(SCRATCH), CARGO_HOME=str(ROOT / "target/wo25-cargo"),
               CARGO_BUILD_JOBS="2", CARGO_TERM_COLOR="never")
    for key in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    results = []

    def run(name, command):
        display = "$ " + shlex.join(map(str, command))
        print(display, flush=True)
        process = subprocess.run(command, cwd=ROOT, env=env, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=1800)
        output = process.stdout
        text = display + "\n" + output + f"\nEXIT_CODE={process.returncode}\n"
        (EVIDENCE / f"{name}.txt").write_text(text)
        print(output, end="", flush=True)
        print(f"EXIT_CODE={process.returncode}", flush=True)
        results.append({"name": name, "exit_code": process.returncode})
        if process.returncode:
            raise SystemExit(process.returncode)
        return output

    version = run("rustc", ["rustc", "--version"])
    match = re.search(r"rustc (\d+)\.(\d+)\.(\d+)", version)
    if not match or tuple(map(int, match.groups())) < (1, 89, 0):
        raise SystemExit("Rust >=1.89 required; select the rustup bin directory explicitly")
    run("cargo", ["cargo", "--version"])
    run("clippy-version", ["cargo", "clippy", "--version"])
    tests = run("cargo-test", ["cargo", "test", "--workspace"])
    run("cargo-test-ignored", ["cargo", "test", "--workspace", "--", "--ignored", "--test-threads=1"])
    run("cargo-fmt", ["cargo", "fmt", "--all", "--", "--check"])
    run("cargo-clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"])
    run("cargo-build", ["cargo", "build", "--locked", "--workspace"])
    run("cli-acceptance", ["bash", "scripts/cli_acceptance.sh"])
    with tempfile.TemporaryDirectory(prefix="interop-", dir=SCRATCH) as work:
        work = Path(work)
        plain = work / "plain.bin"
        password = work / "fixture-password.txt"
        plain.write_bytes(os.urandom(300000))
        password.write_bytes(b"disposable-wo25-interop-fixture\n")
        password.chmod(0o600)
        for cipher in ["aes256gcm", "xchacha20poly1305"]:
            container = work / f"{cipher}.ffimzo"
            run(f"encrypt-{cipher}", ["target/debug/ffimzo", "encrypt", str(plain),
                "--cipher", cipher, "--chunk-size", "65536", "--password-file",
                str(password), "-o", str(container)])
            run(f"interop-{cipher}", ["env", "-u", "PYTHONPATH", ".venv/bin/python",
                "scripts/interop_check_python.py", str(container), str(plain), str(password)])
    counts = [tuple(map(int, match)) for match in re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", tests)]
    totals = dict(zip(["passed", "failed", "ignored"], map(sum, zip(*counts))))

    # --- WO25 Part A: verify any cross-compiled Windows artifact under dist/ ---
    artifacts = {}
    for pe in sorted((ROOT / "dist").glob("*.exe")):
        report = EVIDENCE / f"pe-check-{pe.name}.json"
        run(f"pe-check-{pe.name}", ["python3", "scripts/pe_signature_check.py",
                                    str(pe), "--json", str(report)])
        artifacts[pe.name] = {
            "size_bytes": pe.stat().st_size,
            "sha256": hashlib.sha256(pe.read_bytes()).hexdigest(),
            "pe_check_json": str(report.relative_to(ROOT)),
        }

    summary = {
        "time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": "Linux aarch64 build host; any Windows PE is cross-compiled and never executed",
        "results": results, "test_totals": totals,
        "windows_artifacts": artifacts,
        "binary_sha256": {name: hashlib.sha256((ROOT / "target/debug" / name).read_bytes()).hexdigest()
                          for name in ("ffimzo", "ffimzo-gui")},
    }
    (EVIDENCE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
