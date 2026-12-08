#!/usr/bin/env python3
"""Linux CLI parser regression gate; stdlib only, real binary, bounded children.

Default: low-cost-policy header sweep plus default-policy resource probes.
--default-policy: slower sweep with the actual default reader policy.
Each header byte is XORed with 1 independently, never cumulatively.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import resource
import statistics
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
QUICK = (64, 4, 4, 256)
DEFAULT = (1048576, 64, 64, 2097152)


def snapshot(root):
    return {str(p.relative_to(root)): (None if p.is_dir() else p.read_bytes())
            for p in sorted(root.rglob("*"))}


def run(command, data=None, memory_mib=256, timeout=10):
    def limit():
        resource.setrlimit(resource.RLIMIT_AS, (memory_mib << 20,) * 2)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    start = time.monotonic()
    try:
        proc = subprocess.run(list(map(str, command)), input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout, preexec_fn=limit, cwd=ROOT)
    except subprocess.TimeoutExpired as exc:
        # subprocess.run kills and reaps the child on timeout.
        raise AssertionError(f"HANG/TIMEOUT: {command!r} ({timeout}s)") from exc
    elapsed = time.monotonic() - start
    stderr = proc.stderr.decode(errors="replace")
    assert proc.returncode >= 0, f"SIGNAL/ABORT {proc.returncode}: {stderr}"
    assert proc.returncode != 101 and "panicked at" not in stderr, f"PANIC: {stderr}"
    return proc.returncode, elapsed, proc.stdout, stderr


def expected_mutation(data, stream, free, limits):
    """Independent spec oracle for single-byte mutations, not valid containers.

    If all structural/policy checks pass, altered header AAD cannot authenticate.
    A stream can instead run out of bytes before its first tag is checked.
    """
    if len(data) < 40 or data[:6] != b"OMZIFF":
        return 1
    version, cipher, kdf = struct.unpack_from("<HBB", data, 6)
    if version != 1 or cipher not in (1, 2) or kdf != 1:
        return 1
    m, t, p = struct.unpack_from("<III", data, 10)
    nonce = {1: 12, 2: 24}[cipher]
    h = 52 + nonce
    if (not p or not t or m < min(0xffffffff, p * 8)
            or data[22] != 16 or data[39] != nonce or len(data) < h):
        return 1
    chunk, length = struct.unpack_from("<IQ", data, 40 + nonce)
    if not 1024 <= chunk <= 67108864:
        return 1
    size = h + length + ((length + chunk - 1) // chunk) * 16 + 16
    if not stream and size != len(data):
        return 1
    if length > free:
        return 3
    if m > limits[0] or t > limits[1] or p > limits[2] or m * t > limits[3]:
        return 3
    need = min(length, chunk) + 16 if length else 16
    return 1 if len(data) - h < need else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--default-policy", action="store_true")
    parser.add_argument("--resources-only", action="store_true")
    parser.add_argument("--mutations-only", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve()
    scratch = ROOT / "target/phase10-tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    counts = Counter()
    records = []
    with tempfile.TemporaryDirectory(dir=scratch, prefix="adversarial-") as directory:
        work = Path(directory)
        dest = work / "destination"
        dest.mkdir()
        (dest / "canary").write_bytes(b"destination must remain unchanged")
        (work / "outside-canary").write_bytes(b"sibling must remain unchanged")
        password = work / "fixture-password"
        password.write_bytes(b"disposable parser sweep password\n")
        password.chmod(0o600)
        plain = work / "plain"
        plain.write_bytes(bytes(range(17)))
        candidate = work / "candidate"
        output = dest / "out"
        for cipher in ["aes256gcm", "xchacha20poly1305"]:
            original = work / f"{cipher}.ffimzo"
            rc, _, _, err = run([binary, "encrypt", plain, "-o", original,
                                "--cipher", cipher, "--password-file", password,
                                "--argon2-memory-kib", "8", "--argon2-iterations", "1",
                                "--argon2-parallelism", "1", "--chunk-size", "1024"])
            assert rc == 0, err
            valid = original.read_bytes()
            h = 52 + valid[39]
            print(f"FIXTURE {cipher} header={h} bytes={len(valid)} sha256={hashlib.sha256(valid).hexdigest()}", flush=True)

            def decrypt(data, stream, mode, flags=(), memory=256, timeout=10):
                candidate.write_bytes(data)
                before = snapshot(work)
                command = [binary, "decrypt", "/dev/stdin" if stream else candidate,
                           "-o", output, "--password-file", password, "--temp-mode", mode, *flags]
                result = run(command, data if stream else None, memory, timeout)
                assert snapshot(work) == before, f"DESTINATION/SIBLING CHANGED: {result}"
                assert not output.exists()
                return result

            # Positive controls make it impossible for an always-error binary to
            # pass, and exercise D1 on a real pipe, not just a byte-slice Reader.
            for stream in [False, True]:
                candidate.write_bytes(valid)
                rc, _, _, err = run([binary, "decrypt", "/dev/stdin" if stream else candidate,
                                    "-o", output, "--password-file", password],
                                   valid if stream else None)
                assert rc == 0 and output.read_bytes() == plain.read_bytes(), err
                output.unlink()
                counts["positive_controls"] += 1

            if not args.resources_only:
                limits = DEFAULT if args.default_policy else QUICK
                flags = [] if args.default_policy else [
                    "--max-kdf-memory", str(limits[0]), "--max-kdf-iterations", str(limits[1]),
                    "--max-kdf-parallelism", str(limits[2]), "--max-kdf-work", str(limits[3])]
                for offset in range(h):
                    mutated = bytearray(valid)
                    mutated[offset] ^= 1
                    for stream in [False, True]:
                        for mode in ["auto", "named"]:
                            stat = os.statvfs(dest)
                            expected = expected_mutation(mutated, stream, stat.f_bavail * stat.f_frsize, limits)
                            label = f"{cipher} offset={offset} xor=01 input={'pipe' if stream else 'file'} temp={mode}"
                            try:
                                rc, elapsed, _, err = decrypt(mutated, stream, mode, flags, timeout=30)
                                assert rc == expected, f"expected {expected}, got {rc}: {err}"
                            except AssertionError as exc:
                                raise AssertionError(f"{label}: {exc}") from exc
                            counts[f"mutation_exit_{rc}"] += 1
                            records.append({"kind": "mutation", "cipher": cipher, "offset": offset,
                                            "stream": stream, "mode": mode, "exit": rc, "seconds": elapsed})
                            print(f"PASS {label} exit={rc} seconds={elapsed:.6f}", flush=True)

            if not args.mutations_only:
                # Expected exits are explicit, not learned from the tested binary.
                cases = [
                    ("huge_m", [(10, "I", 0xffffffff)], 3, 3),
                    ("huge_t", [(14, "I", 0xffffffff)], 3, 3),
                    ("huge_p", [(10, "I", 0xffffffff), (18, "I", 0xffffffff)], 3, 3),
                    ("total_work", [(10, "I", 1048576), (14, "I", 3)], 3, 3),
                    ("huge_plaintext", [(h - 8, "Q", 0xffffffffffffffff)], 1, 3),
                    ("huge_chunk", [(h - 12, "I", 0xffffffff)], 1, 1),
                    ("all_huge", [(10, "I", 0xffffffff), (14, "I", 0xffffffff),
                                  (h - 12, "I", 0xffffffff), (h - 8, "Q", 0xffffffffffffffff)], 1, 1),
                    # F1: the 64 MiB KDF must not run for a regular-file size
                    # mismatch even though it is inside the default cost policy.
                    ("size_before_kdf", [(10, "I", 65536), (h - 8, "Q", 18)], 1, None),
                    ("max_chunk_huge_length", [(h - 12, "I", 67108864),
                                               (h - 8, "Q", 0xffffffffffffffff)], 1, 3),
                ]
                for name, patches, file_exit, pipe_exit in cases:
                    data = bytearray(valid)
                    for offset, fmt, value in patches:
                        struct.pack_into("<" + fmt, data, offset, value)
                    candidate.write_bytes(data)
                    info_times = []
                    for _ in range(3):
                        rc, elapsed, _, err = run([binary, "info", candidate], memory_mib=32, timeout=3)
                        expected_info = 1 if name in ("huge_chunk", "all_huge") else 0
                        assert rc == expected_info, f"{name} info exit {rc}: {err}"
                        info_times.append(elapsed)
                    baseline = statistics.median(info_times)
                    budget = max(0.5, baseline * 20)
                    for stream, expected in [(False, file_exit), (True, pipe_exit)]:
                        if expected is None:
                            continue  # stream lacks a length; not a pre-KDF refusal
                        timings = []
                        for _ in range(3):
                            rc, elapsed, _, err = decrypt(data, stream, "auto", memory=32, timeout=3)
                            assert rc == expected, f"{cipher} {name} stream={stream}: exit {rc}, wanted {expected}: {err}"
                            assert elapsed < budget, f"SLOW {name}: {elapsed:.6f}s >= {budget:.6f}s"
                            timings.append(elapsed)
                            counts["resource_processes"] += 1
                        record = {"kind": "resource", "cipher": cipher, "case": name,
                                  "stream": stream, "exit": expected, "info_median_seconds": baseline,
                                  "decrypt_median_seconds": statistics.median(timings),
                                  "max_seconds": max(timings), "budget_seconds": budget,
                                  "rlimit_as_mib": 32}
                        records.append(record)
                        print("PASS RESOURCE " + json.dumps(record, sort_keys=True), flush=True)
    print("SUMMARY " + json.dumps({"counts": dict(counts), "default_policy_sweep": args.default_policy,
                                   "mutation_cases": sum(v for k, v in counts.items() if k.startswith("mutation_exit_")),
                                   "resource_cases": sum(r["kind"] == "resource" for r in records),
                                   "misbehaving_inputs": []}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
