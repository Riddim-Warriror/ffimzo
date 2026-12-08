//! Integration tests for the `omsf` v1 split/merge format.
//!
//! Every failure case asserts two things: the operation failed for the *right
//! reason* (the error names the offending part) and **no output file was
//! produced**.

use std::fs;
use std::path::{Path, PathBuf};

use ffimzo_files::split::{
    merge_file, merge_file_with, split_file, SplitOptions, MANIFEST_EXT, MIN_PART_SIZE,
};
use ffimzo_files::FileError;

/// A deterministic payload so a round trip is byte-exact.
fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

fn manifest_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.{MANIFEST_EXT}"))
}

/// The `.partNNN` path for `index` at the given zero-pad width.
fn part(dir: &Path, name: &str, index: u64, width: usize) -> PathBuf {
    dir.join(format!("{name}.{MANIFEST_EXT}.part{index:0width$}"))
}

fn expected_count(size: u64, part_size: u64) -> u64 {
    if size == 0 {
        0
    } else {
        size.div_ceil(part_size)
    }
}

/// Split `data` into `dir/<name>`, then merge it back and assert byte equality.
fn round_trip(dir: &Path, name: &str, data: &[u8], part_size: u64) {
    let input = dir.join(name);
    fs::write(&input, data).unwrap();
    let manifest = manifest_path(dir, name);
    let report = split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size,
            force: false,
        },
    )
    .unwrap();
    assert_eq!(
        report.part_count,
        expected_count(data.len() as u64, part_size)
    );
    assert_eq!(report.original_size, data.len() as u64);

    let out = dir.join(format!("recovered-{name}"));
    let merged = merge_file(&manifest, &out, false).unwrap();
    assert_eq!(merged.bytes, data.len() as u64);
    assert_eq!(merged.part_count, report.part_count);
    assert_eq!(merged.original_name, name);
    assert_eq!(fs::read(&out).unwrap(), data, "merge must be byte-exact");
}

#[test]
fn round_trips_empty_one_byte_boundary_and_many_parts() {
    let dir = tempfile::tempdir().unwrap();
    // Size 0: no parts at all, only a manifest; merges back to an empty file.
    round_trip(dir.path(), "empty.bin", &[], MIN_PART_SIZE);

    // A single byte in a single part.
    round_trip(dir.path(), "one.bin", &payload(1), MIN_PART_SIZE);

    // Exactly one part.
    round_trip(dir.path(), "exact.bin", &payload(64), 64);
    // One byte less than a full part (still one part) and one byte more (two).
    round_trip(dir.path(), "under.bin", &payload(63), 64);
    round_trip(dir.path(), "over.bin", &payload(65), 64);

    // Many parts, spanning the full ASCII range and a non-multiple tail.
    round_trip(dir.path(), "many.bin", &payload(12_800), 64);
    let dj = tempfile::tempdir().unwrap();
    round_trip(dj.path(), "big.bin", &payload(300_000), 4096);
}

#[test]
fn empty_split_writes_a_manifest_and_no_parts() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("empty.bin");
    fs::write(&input, b"").unwrap();
    let manifest = manifest_path(dir.path(), "empty.bin");
    let report = split_file(&input, &manifest, &SplitOptions::default()).unwrap();
    assert_eq!(report.part_count, 0);
    assert!(manifest.exists());
    let entries: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".part"))
        .collect();
    assert!(
        entries.is_empty(),
        "an empty file has no parts: {entries:?}"
    );
    // sha256 of the empty string is a well-known constant.
    assert_eq!(
        report.whole_sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn part_size_floor_is_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(1000)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    let err = split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: MIN_PART_SIZE - 1,
            force: false,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, FileError::PartSizeTooSmall { requested, minimum }
            if requested == MIN_PART_SIZE - 1 && minimum == MIN_PART_SIZE),
        "got {err:?}"
    );
    assert!(!manifest.exists(), "a refused split writes nothing");
}

#[test]
fn split_refuses_to_overwrite_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(200)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    let second = split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    );
    assert!(
        matches!(second, Err(FileError::OutputExists(_))),
        "got {second:?}"
    );
    // With --force it succeeds.
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: true,
        },
    )
    .unwrap();
}

#[test]
fn tampered_part_fails_and_writes_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(300)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    // Flip one byte inside part 2.
    let p2 = part(dir.path(), "in.bin", 2, 3);
    let mut bytes = fs::read(&p2).unwrap();
    bytes[0] ^= 0xFF;
    fs::write(&p2, &bytes).unwrap();

    let out = dir.path().join("out.bin");
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitPartHashMismatch { index: 2, .. }),
        "got {err:?}"
    );
    assert!(!out.exists(), "a failed merge writes no output");
}

#[test]
fn missing_part_fails_and_writes_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(300)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    fs::remove_file(part(dir.path(), "in.bin", 3, 3)).unwrap();
    let out = dir.path().join("out.bin");
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitMissingPart { index: 3, .. }),
        "got {err:?}"
    );
    assert!(!out.exists());
}

#[test]
fn extra_part_fails_and_writes_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(200)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    // An index beyond the declared count, and the reserved 0.
    fs::write(part(dir.path(), "in.bin", 99, 3), b"junk").unwrap();
    let out = dir.path().join("out.bin");
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitExtraPart { index: 99, .. }),
        "got {err:?}"
    );
    assert!(!out.exists());

    fs::remove_file(part(dir.path(), "in.bin", 99, 3)).unwrap();
    fs::write(part(dir.path(), "in.bin", 0, 3), b"junk").unwrap();
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitExtraPart { index: 0, .. }),
        "got {err:?}"
    );
    assert!(!out.exists());
}

#[test]
fn duplicate_part_fails_and_writes_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(200)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    // `.part1` and `.part001` both name index 1: an ambiguous part set.
    fs::write(part(dir.path(), "in.bin", 1, 1), b"something").unwrap();
    let out = dir.path().join("out.bin");
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitDuplicatePart { index: 1, ref paths } if paths.len() == 2),
        "got {err:?}"
    );
    assert!(!out.exists());
}

#[test]
fn reordered_parts_fail_and_write_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(300)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    // Swap the *contents* of parts 1 and 2 (a rename-based reorder). The manifest
    // binds content to index, so part 1 no longer matches.
    let p1 = part(dir.path(), "in.bin", 1, 3);
    let p2 = part(dir.path(), "in.bin", 2, 3);
    let a = fs::read(&p1).unwrap();
    let b = fs::read(&p2).unwrap();
    fs::write(&p1, &b).unwrap();
    fs::write(&p2, &a).unwrap();

    let out = dir.path().join("out.bin");
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitPartHashMismatch { index: 1, .. }),
        "got {err:?}"
    );
    assert!(!out.exists());
}

#[test]
fn manifest_tampering_is_caught() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(300)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();
    let original = fs::read_to_string(&manifest).unwrap();
    let out = dir.path().join("out.bin");

    // Rewrite the value of a top-level key, preserving everything else.
    let rewrite = |key: &str, new: &str| -> String {
        let mut lines: Vec<String> = original.lines().map(str::to_string).collect();
        let i = lines
            .iter()
            .position(|l| l.starts_with(&format!("{key} ")))
            .unwrap();
        lines[i] = format!("{key} {new}");
        lines.join("\n") + "\n"
    };

    // (a) A wrong whole-file hash: every part verifies, then the whole hash fails.
    fs::write(&manifest, rewrite("whole-sha256", &"0".repeat(64))).unwrap();
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitWholeHashMismatch { .. }),
        "got {err:?}"
    );
    assert!(!out.exists());

    // (b) A wrong part hash: the part that no longer matches is named.
    let mut lines: Vec<String> = original.lines().map(str::to_string).collect();
    let p2_idx = lines.iter().position(|l| l.starts_with("part 2 ")).unwrap();
    let mut fields: Vec<String> = lines[p2_idx].split(' ').map(str::to_string).collect();
    fields[3] = "2".repeat(64);
    lines[p2_idx] = fields.join(" ");
    fs::write(&manifest, lines.join("\n") + "\n").unwrap();
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::SplitPartHashMismatch { index: 2, .. }),
        "got {err:?}"
    );
    assert!(!out.exists());

    // (c) Tampering with the geometry is a structural manifest error.
    fs::write(&manifest, rewrite("size", "299")).unwrap();
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(matches!(err, FileError::SplitManifest(_)), "got {err:?}");
    assert!(!out.exists());

    // (d) An unrecognised field is rejected outright.
    fs::write(&manifest, format!("{original}evil 1\n")).unwrap();
    assert!(matches!(
        merge_file(&manifest, &out, false),
        Err(FileError::SplitManifest(_))
    ));
}

#[test]
fn merge_refuses_to_overwrite_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(200)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    let out = dir.path().join("out.bin");
    fs::write(&out, b"pre-existing").unwrap();
    let err = merge_file(&manifest, &out, false).unwrap_err();
    assert!(matches!(err, FileError::OutputExists(_)), "got {err:?}");
    assert_eq!(fs::read(&out).unwrap(), b"pre-existing");
    // --force replaces it.
    merge_file(&manifest, &out, true).unwrap();
    assert_eq!(fs::read(&out).unwrap(), payload(200));
}

#[test]
fn unicode_and_awkward_names_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "données-🗿.bin",
        "with space.txt",
        "a%b.bin",
        "line\nfeed.bin",
    ] {
        round_trip(dir.path(), name, &payload(500), 64);
    }
}

#[test]
fn cancellation_aborts_with_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, payload(4000)).unwrap();
    let manifest = manifest_path(dir.path(), "in.bin");
    split_file(
        &input,
        &manifest,
        &SplitOptions {
            part_size: 64,
            force: false,
        },
    )
    .unwrap();

    let out = dir.path().join("out.bin");
    // Continue for the first buffer, then stop.
    let mut seen = 0u64;
    let err = merge_file_with(&manifest, &out, false, |n| {
        seen += n;
        seen < 2048
    })
    .unwrap_err();
    assert!(matches!(err, FileError::Cancelled), "got {err:?}");
    assert!(!out.exists(), "a cancelled merge writes no output");
}

#[test]
fn whole_file_hash_matches_an_independent_sha256() {
    // The recorded whole-file hash must equal the SHA-256 of the original bytes
    // (checked independently in the tests via BLAKE3's own sha rec… use sha2 is
    // already a dependency of the crate, so recompute with a plain formula here:
    // the empty-string constant above already pins the algorithm identity).
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("abc.bin");
    fs::write(&input, b"abc").unwrap();
    let manifest = manifest_path(dir.path(), "abc.bin");
    let report = split_file(&input, &manifest, &SplitOptions::default()).unwrap();
    // sha256("abc")
    assert_eq!(
        report.whole_sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
