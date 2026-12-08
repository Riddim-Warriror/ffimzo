#!/usr/bin/env python3
"""WO25b — re-run the full Linux gate set on the final tree and keep raw evidence.

This is the WO24/WO25 gate runner, pointed at ``docs/security/evidence/wo25b/``.
It exists because WO25 changed ``crates/ffimzo-cli/src/signals.rs`` (the
``cfg(unix)`` gate around the POSIX signal handlers) after its last gate run, so
the whole Linux gate set had to be re-run on the *final* tree — most importantly
the **both-cipher interop check**, which is what proves the ``cfg(unix)`` edit did
not touch the wire format (an independent Python implementation still reproduces
the plaintext).

It also re-verifies every cross-compiled Windows PE under ``dist/`` with
``scripts/pe_signature_check.py`` (a parse of the PE security data directory and
the optional-header subsystem, not inference) and folds the subsystem/security
findings into ``summary.json``.

Environment handling, stated so the run is reproducible:

* ``PATH`` must already select the rustup **1.99.1** toolchain bin directory (this
  script does not change the system default and does not install anything);
* ``CARGO_HOME`` is pinned to the in-tree ``target/wo24-cargo`` (git-ignored): the
  WO24 gate run built ``target/debug`` against that home, so re-using it keeps the
  run incremental instead of rebuilding the whole graph on this Raspberry Pi;
* ``TMPDIR`` and the interop fixtures live under the git-ignored ``target/``.

Set PATH to the chosen toolchain bin directory before invoking this script.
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
EVIDENCE = ROOT / "docs/security/evidence/wo25b"
SCRATCH = ROOT / "target/wo25b-tmp"
# Reuse the WO24 isolated Cargo home so the debug build is incremental here.
CARGO_HOME = ROOT / "target/wo24-cargo"


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(TMPDIR=str(SCRATCH), CARGO_HOME=str(CARGO_HOME),
               CARGO_BUILD_JOBS="2", CARGO_TERM_COLOR="never")
    for key in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    results = []

    def run(name, command):
        display = "$ " + shlex.join(map(str, command))
        print(display, flush=True)
        process = subprocess.run(command, cwd=ROOT, env=env, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=3600)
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
        password.write_bytes(b"disposable-wo25b-interop-fixture\n")
        password.chmod(0o600)
        for cipher in ["aes256gcm", "xchacha20poly1305"]:
            container = work / f"{cipher}.ffimzo"
            run(f"encrypt-{cipher}", ["target/debug/ffimzo", "encrypt", str(plain),
                "--cipher", cipher, "--chunk-size", "65536", "--password-file",
                str(password), "-o", str(container)])
            run(f"interop-{cipher}", ["env", "-u", "PYTHONPATH", ".venv/bin/python",
                "scripts/interop_check_python.py", str(container), str(plain), str(password)])
    counts = [tuple(map(int, match)) for match in re.findall(
        r"test result: ok. ([0-9]+) passed; ([0-9]+) failed; ([0-9]+) ignored", tests)]
    totals = dict(zip(["passed", "failed", "ignored"], map(sum, zip(*counts))))

    # --- Part A: verify every cross-compiled Windows artifact under dist/ ---
    artifacts = {}
    for pe in sorted((ROOT / "dist").glob("*.exe")):
        report = EVIDENCE / f"pe-check-{pe.name}.json"
        run(f"pe-check-{pe.name}", ["python3", "scripts/pe_signature_check.py",
                                    str(pe), "--json", str(report)])
        parsed = json.loads(report.read_text())
        artifacts[pe.name] = {
            "size_bytes": pe.stat().st_size,
            "sha256": hashlib.sha256(pe.read_bytes()).hexdigest(),
            "pe_kind": parsed["pe"]["pe_kind"],
            "machine": parsed["pe"]["machine"],
            "subsystem": parsed["pe"]["subsystem"],
            "subsystem_name": parsed["pe"]["subsystem_name"],
            "is_console_subsystem": parsed["pe"]["is_console_subsystem"],
            "security_directory_index": parsed["security"]["security_directory_index"],
            "security_directory_offset": parsed["security"]["win_certificate_file_offset"],
            "security_directory_size": parsed["security"]["certificate_table_size"],
            "embedded_authenticode_present": parsed["security"]["embedded_authenticode_present"],
            "pe_check_json": str(report.relative_to(ROOT)),
        }

    summary = {
        "time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": "Linux aarch64 build host; any Windows PE is cross-compiled and never executed",
        "cargo_home": str(CARGO_HOME.relative_to(ROOT)),
        "results": results, "test_totals": totals,
        "windows_artifacts": artifacts,
        "binary_sha256": {name: hashlib.sha256((ROOT / "target/debug" / name).read_bytes()).hexdigest()
                          for name in ("ffimzo", "ffimzo-gui")
                          if (ROOT / "target/debug" / name).exists()},
    }
    (EVIDENCE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
