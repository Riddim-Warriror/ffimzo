#!/usr/bin/env python3
"""Black-box deletion acceptance. Never invokes a destructive deletion action.

Only self-created disposable fixtures are written/cleaned by this harness.
The binary receives --dry-run, or deliberately lacks --yes and must refuse.
"""
import json
import pathlib
import subprocess
import sys
import tempfile


def main():
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="ffimzo-shred-accept-") as directory:
        root = pathlib.Path(directory)
        selected = root / "selected"
        selected.mkdir()
        paths = [selected / f'file-{i}-"\n' for i in range(7)]
        for path in paths:
            path.write_bytes(b"CONTENT-ONLY-CANARY")
        before = {p: p.stat() for p in paths}

        def call(*args):
            return subprocess.run(
                [binary, "shred", "--allowed-root", str(root), *map(str, args)],
                capture_output=True, text=True, timeout=30,
            )

        out = call("--dry-run", "--overwrite", "--verify", *paths)
        assert out.returncode == 0, out.stderr + out.stdout
        records = [json.loads(line) for line in out.stdout.splitlines()]
        assert len(records) == len(paths) == 7
        required = {
            "schema", "path", "kind", "size", "action", "passes_requested",
            "passes_completed", "verify_requested", "verified", "truncate_requested",
            "truncated", "unlinked", "dry_run", "outcome", "started_unix_ms",
            "finished_unix_ms", "filesystem", "media", "warning", "error",
        }
        assert {record["path"] for record in records} == {str(p) for p in paths}
        for record in records:
            assert set(record) == required
            assert record["schema"] == 1 and record["size"] == len(b"CONTENT-ONLY-CANARY")
            assert record["action"] == "overwrite_then_unlink"
            assert record["passes_requested"] == 1 and record["passes_completed"] == 0
            assert record["verify_requested"] and not record["verified"]
            assert record["dry_run"] and not record["unlinked"]
            assert record["outcome"] == "would_delete" and record["error"] is None
            assert record["finished_unix_ms"] >= record["started_unix_ms"] > 0
            assert "NOT physical erasure" in record["warning"]
        assert "CONTENT-ONLY-CANARY" not in out.stdout
        for path in paths:
            after = path.stat()
            old = before[path]
            assert (after.st_ino, after.st_mtime_ns, after.st_ctime_ns, after.st_atime_ns, after.st_size) == (
                old.st_ino, old.st_mtime_ns, old.st_ctime_ns, old.st_atime_ns, old.st_size,
            )
            assert path.read_bytes() == b"CONTENT-ONLY-CANARY"

        refused = call(paths[0])
        assert refused.returncode == 1 and "explicit --yes" in refused.stderr
        assert paths[0].read_bytes() == b"CONTENT-ONLY-CANARY"
        # Canary is outside the selected directory but still in the allowed root:
        # root containment alone must NOT grant consent to traverse this link.
        outside = root / "outside"
        outside.mkdir()
        canary = outside / "canary"
        canary.write_bytes(b"OUTSIDE-CANARY")
        (selected / "escape").symlink_to(outside, target_is_directory=True)
        refused = call("--dry-run", "--recursive", selected)
        assert refused.returncode == 1
        records = [json.loads(line) for line in refused.stdout.splitlines()]
        assert len(records) == 1 and records[0]["outcome"] == "refused"
        assert "symlink refused" in records[0]["error"]
        assert canary.read_bytes() == b"OUTSIDE-CANARY"
        assert all(p.exists() for p in paths)
        print("SHRED ACCEPTANCE PASS: 7-file dry-run, JSON schema/escaping, metadata preserved, confirmation refused, outside-link canary intact; no destructive CLI calls")


if __name__ == "__main__":
    main()
