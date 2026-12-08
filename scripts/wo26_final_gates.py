#!/usr/bin/env python3
"""WO26 — final consolidation gate run.

Re-runs the complete Linux verification set on the frozen tree and keeps the raw
output under ``docs/security/evidence/final/``, so a reader can check every
"met" DoD item against a command that was actually executed (not a doc claim).

Environment handling, stated so the run is reproducible:

* ``PATH`` must already select the rustup **1.99.1** toolchain bin directory (this
  script changes no system default and installs nothing);
* ``CARGO_HOME`` is pinned to the in-tree, git-ignored ``target/wo24-cargo`` so
  the build is incremental on this Raspberry Pi;
* ``TMPDIR`` and the interop/fixture files live under the git-ignored ``target/``.

It writes: ``host.txt``, one ``<step>.txt`` per command, ``runner.log`` (every
command concatenated) and ``summary.json``.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "docs/security/evidence/final"
SCRATCH = ROOT / "target/wo26-tmp"
CARGO_HOME = ROOT / "target/wo24-cargo"
AUDIT_DB = ROOT / "target/wo23-advisory-db"
AUDIT_BIN = ROOT / "target/wo23-tools/bin/cargo-audit"


def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(TMPDIR=str(SCRATCH), CARGO_HOME=str(CARGO_HOME),
               CARGO_BUILD_JOBS="2", CARGO_TERM_COLOR="never")
    for key in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    results = []

    # --- host description: makes every number below interpretable ---------
    host_lines = []
    for label, command in [
        ("date -u", ["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"]),
        ("uname -a", ["uname", "-a"]),
        ("kernel", ["uname", "-r"]),
        ("arch", ["uname", "-m"]),
        ("nproc", ["nproc"]),
        ("meminfo", ["grep", "MemTotal", "/proc/meminfo"]),
        ("df -h /", ["df", "-h", "/"]),
    ]:
        out = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT).stdout.strip()
        host_lines.append(f"{label}: {out}")
    (EVIDENCE / "host.txt").write_text("\n".join(host_lines) + "\n")
    print("\n".join(host_lines))

    def run(name, command, check=True, extra_env=None):
        display = "$ " + shlex.join(map(str, command))
        print(display, flush=True)
        run_env = dict(env)
        if extra_env:
            run_env.update(extra_env)
        process = subprocess.run(command, cwd=ROOT, env=run_env, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=3600)
        output = process.stdout
        text = display + "\n" + output + f"\nEXIT_CODE={process.returncode}\n"
        (EVIDENCE / f"{name}.txt").write_text(text)
        with (EVIDENCE / "runner.log").open("a") as handle:
            handle.write(text + "\n")
        print(output, end="", flush=True)
        print(f"EXIT_CODE={process.returncode}", flush=True)
        results.append({"name": name, "exit_code": process.returncode})
        if check and process.returncode:
            raise SystemExit(process.returncode)
        return output

    (EVIDENCE / "runner.log").write_text("")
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
    run("cargo-build-release", ["cargo", "build", "--locked", "--release", "-p", "ffimzo-cli"])
    run("cli-acceptance", ["bash", "scripts/cli_acceptance.sh"])

    # --- both-cipher interop against an independent Python implementation --
    with tempfile.TemporaryDirectory(prefix="interop-", dir=SCRATCH) as work:
        work = Path(work)
        plain = work / "plain.bin"
        password = work / "fixture-password.txt"
        plain.write_bytes(os.urandom(300000))
        password.write_bytes(b"disposable-wo26-interop-fixture\n")
        password.chmod(0o600)
        for cipher in ["aes256gcm", "xchacha20poly1305"]:
            container = work / f"{cipher}.ffimzo"
            run(f"encrypt-{cipher}", ["target/debug/ffimzo", "encrypt", str(plain),
                "--cipher", cipher, "--chunk-size", "65536", "--password-file",
                str(password), "-o", str(container)])
            run(f"interop-{cipher}", ["env", "-u", "PYTHONPATH", ".venv/bin/python",
                "scripts/interop_check_python.py", str(container), str(plain), str(password)])

    # --- dependency advisories against a pinned RustSec database -----------
    if AUDIT_BIN.exists() and AUDIT_DB.exists():
        revision = subprocess.check_output(["git", "-C", str(AUDIT_DB), "rev-parse", "HEAD"], text=True).strip()
        run("cargo-audit", ["cargo", "audit", "--db", str(AUDIT_DB), "--no-fetch",
                            "--file", "Cargo.lock", "--color", "never"],
            extra_env={"CARGO_HOME": str(ROOT / "target/wo23-cargo"),
                       "PATH": str(ROOT / "target/wo23-tools/bin") + os.pathsep + env["PATH"]})
        results[-1]["rustsec_db_revision"] = revision
    else:
        results.append({"name": "cargo-audit", "exit_code": None,
                        "note": "cargo-audit or advisory DB absent; see docs/security/12_advisory_triage.md"})

    # --- GUI screenshot evidence check (positive control) ------------------
    run("gui-shots", ["env", "-u", "PYTHONPATH", ".venv/bin/python", "scripts/check_committed_shots.py"])

    # --- cross-compiled PE static re-verification --------------------------
    for pe in sorted((ROOT / "dist").glob("*.exe")):
        run(f"pe-check-{pe.name}", ["env", "-u", "PYTHONPATH", ".venv/bin/python",
                                    "scripts/pe_signature_check.py", str(pe)])

    counts = [tuple(map(int, m)) for m in re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", tests)]
    totals = dict(zip(["passed", "failed", "ignored"], map(sum, zip(*counts))))

    release = {}
    for name in ("ffimzo", "ffimzo-gui"):
        path = ROOT / "target/release" / name
        if path.exists():
            release[name] = {"path": str(path.relative_to(ROOT)),
                             "size_bytes": path.stat().st_size,
                             "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    summary = {
        "time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": "Linux aarch64 (Raspberry Pi); any Windows PE is cross-compiled and never executed",
        "host": {line.split(":")[0]: line.split(":", 1)[1].strip() for line in host_lines},
        "cargo_home": str(CARGO_HOME.relative_to(ROOT)),
        "results": results,
        "test_totals": totals,
        "release_binaries": release,
    }
    (EVIDENCE / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
