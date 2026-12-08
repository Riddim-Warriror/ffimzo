#!/usr/bin/env python3
"""Run Phase 6 gates serially; raw evidence and all fixtures stay in the repo."""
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
EVIDENCE = ROOT / "docs/security/evidence/phase6"
SCRATCH = ROOT / "target/phase6-tmp"


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(SCRATCH)
    env["CARGO_BUILD_JOBS"] = "2"
    results = []

    def run(name, command):
        print("$ " + shlex.join(map(str, command)), flush=True)
        process = subprocess.run(command, cwd=ROOT, env=env, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=600)
        output = process.stdout
        text = "$ " + shlex.join(map(str, command)) + "\n" + output + f"\nEXIT_CODE={process.returncode}\n"
        (EVIDENCE / f"{name}.txt").write_text(text)
        print(output, end="", flush=True)
        print(f"EXIT_CODE={process.returncode}", flush=True)
        results.append({"name": name, "exit_code": process.returncode,
                        "log": str((EVIDENCE / f"{name}.txt").relative_to(ROOT))})
        if process.returncode:
            raise SystemExit(process.returncode)
        return output

    run("host", ["sh", "-c", "uname -a; rustc --version; cargo --version; df -h .; free -h; git diff --stat"])
    tests = run("cargo-test", ["cargo", "test", "--workspace"])
    run("cargo-test-ignored", ["cargo", "test", "--workspace", "--", "--ignored", "--test-threads=1"])
    run("cargo-fmt", ["cargo", "fmt", "--all", "--", "--check"])
    run("cargo-clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"])
    run("cargo-build", ["cargo", "build", "-p", "ffimzo-cli"])
    run("cli-acceptance", ["bash", "scripts/cli_acceptance.sh"])
    run("shred-help", ["target/debug/ffimzo", "shred", "--help"])
    with tempfile.TemporaryDirectory(prefix="interop-phase6-", dir=SCRATCH) as work:
        work = Path(work)
        plain = work / "plain.bin"
        password = work / "fixture-password.txt"
        plain.write_bytes(os.urandom(300000) + b"OMZIFF-PHASE6-INTEROP-CANARY-TEST!")
        password.write_bytes(b"disposable-phase6-interop-test-password\n")
        password.chmod(0o600)
        for cipher in ["aes256gcm", "xchacha20poly1305"]:
            container = work / f"{cipher}.ffimzo"
            run(f"encrypt-{cipher}", ["target/debug/ffimzo", "encrypt", str(plain),
                "--cipher", cipher, "--chunk-size", "65536", "--password-file",
                str(password), "-o", str(container)])
            run(f"interop-{cipher}", ["env", "-u", "PYTHONPATH", ".venv/bin/python",
                "scripts/interop_check_python.py", str(container), str(plain), str(password)])
        # One real CLI media-classification sample, still dry-run.
        run("shred-media-sample", ["target/debug/ffimzo", "shred", "--allowed-root", str(work),
            "--dry-run", "--overwrite", "--verify", str(plain)])
    counts = [tuple(map(int, match)) for match in re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", tests)]
    totals = dict(zip(["passed", "failed", "ignored"], map(sum, zip(*counts))))
    summary = {
        "time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": "Linux only; Windows unbuilt/untested; no physical erasure tested",
        "results": results, "test_totals": totals,
        "binary_sha256": hashlib.sha256((ROOT / "target/debug/ffimzo").read_bytes()).hexdigest(),
    }
    (EVIDENCE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
