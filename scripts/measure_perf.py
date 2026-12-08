#!/usr/bin/env python3
"""Measure ffimzo wall-clock throughput and peak RSS on this host.

Numbers produced here are the only performance figures quoted in
docs/COMPARISON.md; they are labelled with the host they were measured on.

Sampled peak RSS is the **child's own** high-water mark, read from
`/proc/<pid>/status` `VmHWM` while the child lives. That is only meaningful
because the child is started with `fork()` + `execve()` (not `posix_spawn`) and
`VmHWM` is sampled **only after the exec**: at `fork()` the child briefly shares
a copy-on-write view of this interpreter's address space, but `execve` installs a
fresh `mm`, which resets the high-water mark — so the figure is the target
binary's, not the harness's. (The previous version of this script used
`os.posix_spawn` + `os.wait4().ru_maxrss`; on Linux that child shares the
parent's `mm` until exec, so `ru_maxrss` reported this interpreter's resident
set — a harness-floor number, not the tool's. The `harness_self_check()` below
demonstrates both and refuses to let that regress silently.) Sampling can miss
a peak between the final sample and process exit: the reported maximum is a
lower bound, not an exact lifetime peak. An unsampled child is an error, not zero.

Usage: scripts/measure_perf.py [path-to-ffimzo] [scratch-dir]
       scripts/measure_perf.py --self-check
"""

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "target" / "release" / "ffimzo")
SCRATCH = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "target" / "phase12-perf"
MB = 1024 * 1024
SAMPLE_INTERVAL = 0.002  # seconds between VmHWM samples
SELF_CHECK_HOLD = 128 * MB  # parent footprint used to prove the metric is the child's


def _vmhwm_kb(pid):
    """The high-water RSS (KiB) of `pid` from /proc, or None if it is gone."""
    try:
        with open(f"/proc/{pid}/status", "rb") as f:
            for line in f:
                if line.startswith(b"VmHWM:"):
                    return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    return None


def _vmrss_kb(pid):
    """Current RSS (KiB) of `pid` from /proc, or None if it is gone."""
    try:
        with open(f"/proc/{pid}/status", "rb") as f:
            for line in f:
                if line.startswith(b"VmRSS:"):
                    return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    return None


def run(argv):
    """fork()+execve() argv; return (seconds, child_peak_kb, exit_code).

    `child_peak_kb` is the child's own `/proc/<pid>/status` `VmHWM` sampled after
    the exec (0 if the child was too short to sample — none of the measured
    operations are).
    """
    target = os.path.realpath(argv[0])
    t0 = time.monotonic()
    devnull = os.open(os.devnull, os.O_WRONLY)
    pid = os.fork()
    if pid == 0:  # child
        try:
            os.dup2(devnull, 1)
            os.dup2(devnull, 2)
            os.execv(argv[0], argv)
        except BaseException:
            os._exit(127)
    # parent
    peak_kb = 0
    exec_seen = False
    status = 0
    while True:
        wpid, st, _ru = os.wait4(pid, os.WNOHANG)
        if wpid == pid:
            status = st
            break
        if not exec_seen:
            try:
                exec_seen = os.path.realpath(f"/proc/{pid}/exe") == target
            except (FileNotFoundError, ProcessLookupError):
                exec_seen = False
        if exec_seen:
            hwm = _vmhwm_kb(pid)
            if hwm is not None and hwm > peak_kb:
                peak_kb = hwm
        time.sleep(SAMPLE_INTERVAL)
    os.close(devnull)
    elapsed = time.monotonic() - t0
    code = os.waitstatus_to_exitcode(status)
    return elapsed, peak_kb, code


def run_legacy_posix_spawn(argv):
    """The defective method, kept only so `harness_self_check` can show that it
    measured this interpreter. Returns the child's `ru_maxrss` (KiB)."""
    devnull = os.open(os.devnull, os.O_WRONLY)
    actions = [
        (os.POSIX_SPAWN_DUP2, devnull, 1),
        (os.POSIX_SPAWN_DUP2, devnull, 2),
    ]
    pid = os.posix_spawn(argv[0], argv, os.environ, file_actions=actions)
    _, _status, ru = os.wait4(pid, 0)
    os.close(devnull)
    return ru.ru_maxrss


def harness_self_check():
    """Prove the peak-RSS metric measures the child, not this script.

    A `sleep` (a ~1 MiB process that cannot touch 128 MiB) is measured idle and
    then again after this process allocates `SELF_CHECK_HOLD`. A correct metric
    gives the same small number both times; the old `posix_spawn` metric jumps to
    the parent's footprint. The check FAILS loudly if the metric drifts.
    """
    small = ["/bin/sleep", "0.25"]
    if not os.path.exists(small[0]):
        small = ["/usr/bin/sleep", "0.25"]
    print("# harness self-check — the peak-RSS number below must be the child's, not this harness's")
    print(f"#   interpreter own RSS: {_vmrss_kb(os.getpid()):.0f} KiB (pid {os.getpid()})")
    _s, idle_kb, idle_code = run(small)
    print(f"#   child `sleep` idle:            VmHWM {idle_kb/1024:8.2f} MiB  (fork+exec + VmHWM; exit {idle_code})")
    legacy_kb = run_legacy_posix_spawn(small)
    print(f"#   child `sleep` idle:            ru_maxrss {legacy_kb/1024:8.2f} MiB  (legacy posix_spawn+wait4)")
    hold = bytearray(SELF_CHECK_HOLD)
    for i in range(0, len(hold), 4096):
        hold[i] = 1  # touch every page so the parent really holds it
    _s, loaded_kb, code = run(small)
    legacy_loaded_kb = run_legacy_posix_spawn(small)
    del hold
    print(f"#   parent now holds {SELF_CHECK_HOLD//MB} MiB; same child: VmHWM {loaded_kb/1024:8.2f} MiB  (exit {code})")
    print(f"#   parent now holds {SELF_CHECK_HOLD//MB} MiB; same child: ru_maxrss {legacy_loaded_kb/1024:8.2f} MiB  (legacy)")
    if idle_code != 0 or code != 0 or idle_kb <= 0 or loaded_kb <= 0:
        raise SystemExit("harness self-check FAILED: child failed or no post-exec sample")
    if abs(loaded_kb - idle_kb) > 4096:
        raise SystemExit(
            f"harness self-check FAILED: the VmHWM metric moved by "
            f"{(loaded_kb-idle_kb)/1024:.1f} MiB when the parent allocated memory — "
            f"it is measuring the harness, not the child"
        )
    if legacy_loaded_kb < idle_kb + SELF_CHECK_HOLD // 1024 // 2:
        raise SystemExit(
            "harness self-check FAILED: the legacy posix_spawn metric did not move "
            "with the parent footprint — the contrast this script relies on is not reproduced"
        )
    print("#   => VmHWM is stable as the parent grows; the legacy metric is not. OK.")
    print()


def report(label, argv, size_bytes):
    secs, rss_kb, code = run(argv)
    mbps = (size_bytes / MB) / secs if secs > 0 else float("inf")
    print(
        f"{label}: {secs:.2f} s  {mbps:7.2f} MiB/s  "
        f"sampled peak RSS(VmHWM) {rss_kb/1024:.1f} MiB  exit {code}"
    )
    if code != 0 or rss_kb <= 0:
        raise SystemExit(f"measurement FAILED: {label}: exit {code}, sampled RSS {rss_kb}")
    return secs, mbps, rss_kb, code


def main():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    pw = SCRATCH / "pw"
    pw.write_bytes(b"perf-password\n")
    os.chmod(pw, 0o600)

    big = SCRATCH / "p256.bin"
    mid = SCRATCH / "p64.bin"
    if not big.exists() or big.stat().st_size != 256 * MB:
        with open(big, "wb") as f:
            f.write(os.urandom(256 * MB))
    if not mid.exists() or mid.stat().st_size != 64 * MB:
        with open(mid, "wb") as f:
            f.write(os.urandom(64 * MB))

    print("# ffimzo performance — measured on this host by scripts/measure_perf.py")
    print(f"# binary: {BIN} ({os.path.getsize(BIN)} bytes)")
    print("# peak RSS method: fork()+execve(), /proc/<pid>/status VmHWM sampled only after exec")
    print()

    harness_self_check()

    print("# hash a 256 MiB file")
    for alg in ("sha256", "sha512", "blake3"):
        report(f"hash {alg}", [BIN, "hash", "--algorithm", alg, str(big)], 256 * MB)

    print()
    print("# encrypt/decrypt a 64 MiB file (AES-256-GCM, 1 MiB chunks, default Argon2id 64 MiB/t=3/p=4)")
    enc = SCRATCH / "p64.ffimzo"
    report(
        "encrypt",
        [BIN, "encrypt", str(mid), "-o", str(enc), "--chunk-size", str(MB),
         "--password-file", str(pw), "--force"],
        64 * MB,
    )
    out = SCRATCH / "p64.out"
    report(
        "decrypt",
        [BIN, "decrypt", str(enc), "-o", str(out), "--password-file", str(pw), "--force"],
        64 * MB,
    )

    print()
    print("# split/merge a 256 MiB file (8 MiB parts; SHA-256 per part + whole)")
    report("split", [BIN, "split", str(big), "--part-size", "8M", "--force"], 256 * MB)
    report("merge", [BIN, "merge", str(big) + ".omsf", "-o", str(SCRATCH / "merged.bin"), "--force"], 256 * MB)


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-check"]:
        harness_self_check()
    else:
        main()
