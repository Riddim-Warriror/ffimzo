//! Append (`oapx` v1) integration tests: round-trips, chain growth, tamper and
//! truncation refusals, permission and link guards.
//!
//! Every test works inside its own `tempfile::TempDir`; nothing outside it is
//! read, written or removed.

use std::fs;
use std::path::Path;

use ffimzo_files::append::{self, ChainState};
use ffimzo_files::FileError;
use tempfile::TempDir;

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

/// No entry in `dir` other than the ones named: proves a failed append left no
/// temp file and no staged name behind.
fn only_these(dir: &Path, expected: &[&str]) {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
    want.sort();
    assert_eq!(names, want, "unexpected directory contents in {dir:?}");
}

#[test]
fn append_round_trips_and_extracts_every_part() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let first = dir.path().join("secret.enc");
    let second = dir.path().join("notes.txt");
    write(&carrier, b"public carrier payload");
    write(&first, &vec![0xABu8; 4096]);
    write(&second, b"appended text\n");

    let report = append::append_files(&carrier, &[first.clone(), second.clone()]).unwrap();
    assert_eq!(report.base_len, 22, "the original payload length");
    assert_eq!(report.appended.len(), 2);
    assert_eq!(report.total_len, 22 + 4096 + 424 + 14 + 424);

    let listed = append::list_append(&carrier).unwrap();
    assert!(listed.is_intact(), "{:?}", listed.state);
    assert_eq!(listed.base_len, 22);
    assert_eq!(listed.records.len(), 2);
    assert_eq!(listed.records[0].name, "secret.enc");
    assert_eq!(listed.records[0].len, 4096);
    assert_eq!(listed.records[1].name, "notes.txt");
    assert!(listed.records.iter().all(|r| r.verified));

    // The original payload is recoverable byte-for-byte.
    let original_out = dir.path().join("recovered-original");
    let x = append::extract_original(&carrier, &original_out, false).unwrap();
    assert_eq!(x.len, 22);
    assert_eq!(read(&original_out), b"public carrier payload");

    // And each record too.
    let first_out = dir.path().join("recovered-first");
    append::extract_record(&carrier, 1, &first_out, false).unwrap();
    assert_eq!(read(&first_out), read(&first));
    let second_out = dir.path().join("recovered-second");
    append::extract_record(&carrier, 2, &second_out, false).unwrap();
    assert_eq!(read(&second_out), read(&second));
}

#[test]
fn appending_to_a_file_that_already_has_records_extends_the_chain() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    write(&carrier, b"base");

    let a = dir.path().join("a.bin");
    let b = dir.path().join("b.bin");
    write(&a, b"alpha");
    write(&b, b"bravo");

    append::append_files(&carrier, std::slice::from_ref(&a)).unwrap();
    let second = append::append_files(&carrier, std::slice::from_ref(&b)).unwrap();
    assert_eq!(second.previous_records, 1);
    assert_eq!(second.base_len, 4);
    assert_eq!(second.appended.len(), 1);

    let listed = append::list_append(&carrier).unwrap();
    assert!(listed.is_intact());
    assert_eq!(
        listed.base_len, 4,
        "the original payload boundary must not move"
    );
    assert_eq!(listed.records.len(), 2);
    assert_eq!(listed.records[0].name, "a.bin");
    assert_eq!(listed.records[1].name, "b.bin");

    // A second append keeps the same chain id (it is one chain).
    let third = append::append_files(&carrier, std::slice::from_ref(&a)).unwrap();
    assert_eq!(third.chain_id, second.chain_id);

    let out = dir.path().join("third");
    append::extract_record(&carrier, 3, &out, false).unwrap();
    assert_eq!(read(&out), b"alpha");
    let original = dir.path().join("original");
    append::extract_original(&carrier, &original, false).unwrap();
    assert_eq!(read(&original), b"base");
}

#[test]
fn tampered_payload_is_detected_and_extraction_refuses_with_no_output() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    write(&carrier, b"carrier");
    write(&src, &vec![7u8; 512]);
    append::append_files(&carrier, &[src]).unwrap();

    let listed = append::list_append(&carrier).unwrap();
    let offset = listed.records[0].offset;
    let mut bytes = read(&carrier);
    bytes[offset as usize] ^= 0x01;
    write(&carrier, &bytes);

    let after = append::list_append(&carrier).unwrap();
    assert!(
        matches!(after.state, ChainState::DigestMismatch),
        "expected a digest mismatch, got {:?}",
        after.state
    );
    assert!(!after.records[0].verified);

    let out = dir.path().join("must-not-exist");
    let err = append::extract_record(&carrier, 1, &out, false).unwrap_err();
    assert!(
        matches!(err, FileError::AppendPayloadHashMismatch { index: 1, .. }),
        "got {err:?}"
    );
    assert!(
        !out.exists(),
        "no output may be published from a bad digest"
    );

    // Appending must also refuse: it cannot verify the existing chain.
    let extra = dir.path().join("extra.bin");
    write(&extra, b"more");
    let err = append::append_files(&carrier, &[extra]).unwrap_err();
    assert!(
        matches!(err, FileError::AppendPayloadHashMismatch { .. }),
        "got {err:?}"
    );
    // ... and leave the target exactly as it was.
    assert_eq!(read(&carrier), bytes);
    only_these(dir.path(), &["carrier.bin", "src.bin", "extra.bin"]);
}

#[test]
fn truncated_chain_is_reported_and_refused_without_writing() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    let second = dir.path().join("second.bin");
    write(&carrier, b"0123456789");
    write(&src, b"first-payload!!");
    write(&second, b"second-payload!");
    append::append_files(&carrier, std::slice::from_ref(&src)).unwrap();
    append::append_files(&carrier, &[second]).unwrap();
    let full = read(&carrier);

    // Cut the tail off inside the *last* trailer: the first record survives, so
    // the damage is detectable and precisely locatable.
    let truncated = &full[..full.len() - 100];
    write(&carrier, truncated);
    let before = read(&carrier);

    let listed = append::list_append(&carrier).unwrap();
    match &listed.state {
        ChainState::Damaged { detail } => assert!(
            detail.contains("not a complete record"),
            "the diagnosis must say what is wrong: {detail}"
        ),
        other => panic!("expected a damaged chain, got {other:?}"),
    }
    assert_eq!(listed.base_len, 10, "the original boundary is still known");
    assert_eq!(
        listed.records.len(),
        1,
        "the surviving record must still be listed"
    );
    assert_eq!(listed.records[0].name, "src.bin");

    let extra = dir.path().join("extra.bin");
    write(&extra, b"more");
    let err = append::append_files(&carrier, &[extra]).unwrap_err();
    assert!(
        matches!(err, FileError::AppendDamagedTail { .. }),
        "got {err:?}"
    );
    assert_eq!(read(&carrier), before, "nothing may be written");
    only_these(
        dir.path(),
        &["carrier.bin", "src.bin", "second.bin", "extra.bin"],
    );
}

#[test]
fn truncating_every_trailer_is_reported_as_a_plain_file_not_as_intact_records() {
    // The honest limitation, pinned by a test: a truncation that removes *every*
    // trailer leaves nothing of ours in the file, so it is indistinguishable
    // from a file that never had records. Nothing is claimed about it -- and
    // appending then treats the surviving bytes as the original payload.
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    write(&carrier, b"base");
    write(&src, b"payload");
    append::append_files(&carrier, &[src]).unwrap();
    let full = read(&carrier);
    let payload_only = &full[..4 + 7];
    write(&carrier, payload_only);

    let listed = append::list_append(&carrier).unwrap();
    assert!(listed.records.is_empty());
    assert_eq!(listed.base_len, 11);
    assert!(
        listed.is_intact(),
        "with no trailer there is nothing to call damaged"
    );
}

#[test]
fn a_corrupted_trailer_metadata_block_is_not_mistaken_for_a_record() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    write(&carrier, b"carrier");
    write(&src, b"payload");
    append::append_files(&carrier, &[src]).unwrap();

    // Flip a byte in the trailer's name field: the trailer's own SHA-256 must
    // catch it, so the chain ends "before" it and the file reads as damaged.
    let total = read(&carrier);
    let trailer_start = total.len() - ffimzo_files::TRAILER_LEN;
    let mut bytes = total.clone();
    bytes[trailer_start + 110] ^= 0x20;
    write(&carrier, &bytes);

    let listed = append::list_append(&carrier).unwrap();
    assert!(
        matches!(listed.state, ChainState::Damaged { .. }),
        "a corrupted trailer must be reported, not parsed: {:?}",
        listed.state
    );
    // The payload is still intact inside the file, but nothing claims it now.
    assert!(listed.records.len() <= 1);
}

#[test]
fn any_trailer_byte_flip_is_caught_at_every_offset() {
    // Exhaustive over the trailer: no single-byte edit may leave a chain that
    // reads as intact with the edited record still trusted.
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    write(&carrier, b"carrier");
    write(&src, b"payload!");
    append::append_files(&carrier, &[src]).unwrap();
    let clean = read(&carrier);
    let start = clean.len() - ffimzo_files::TRAILER_LEN;

    for i in 0..ffimzo_files::TRAILER_LEN {
        let mut bytes = clean.clone();
        bytes[start + i] ^= 0x01;
        write(&carrier, &bytes);
        let listed = append::list_append(&carrier).unwrap();
        let trusted = listed.is_intact()
            && listed
                .records
                .iter()
                .any(|r| r.verified && r.offset + r.len == start as u64);
        assert!(
            !trusted,
            "a single-bit flip at trailer offset {i} was accepted as an intact record"
        );
    }
    write(&carrier, &clean);
    assert!(append::list_append(&carrier).unwrap().is_intact());
}

#[test]
fn unicode_and_space_names_round_trip() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("キャリア.bin");
    let tricky = dir.path().join("mémoire — été 2026 (v2).txt");
    write(&carrier, b"carrier");
    write(&tricky, b"unicode payload");
    append::append_files(&carrier, &[tricky]).unwrap();

    let listed = append::list_append(&carrier).unwrap();
    assert!(listed.is_intact());
    assert_eq!(listed.records[0].name, "mémoire — été 2026 (v2).txt");

    let out_dir = dir.path().join("out");
    fs::create_dir(&out_dir).unwrap();
    let created = append::extract_all(&carrier, &out_dir, false).unwrap();
    assert_eq!(created.len(), 2);
    assert_eq!(read(&created[0]), b"carrier");
    assert_eq!(read(&created[1]), b"unicode payload");
    assert!(created[1]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .ends_with("mémoire — été 2026 (v2).txt"));
}

#[test]
fn empty_payloads_and_a_new_target_are_supported() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("does-not-exist.bin");
    let empty = dir.path().join("empty.bin");
    write(&empty, b"");
    let report = append::append_files(&carrier, std::slice::from_ref(&empty)).unwrap();
    assert_eq!(
        report.base_len, 0,
        "a new target has an empty original payload"
    );
    assert_eq!(report.appended[0].len, 0);

    let listed = append::list_append(&carrier).unwrap();
    assert!(listed.is_intact());
    assert_eq!(listed.records.len(), 1);
    let out = dir.path().join("empty-out");
    append::extract_record(&carrier, 1, &out, false).unwrap();
    assert_eq!(read(&out), b"");
}

#[test]
fn read_only_targets_hard_links_and_directories_are_refused() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    write(&carrier, b"carrier");
    write(&src, b"payload");

    // read-only target
    let mut perms = fs::metadata(&carrier).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&carrier, perms).unwrap();
    let err = append::append_files(&carrier, std::slice::from_ref(&src)).unwrap_err();
    assert!(
        matches!(err, FileError::AppendTargetUnsupported { .. }),
        "got {err:?}"
    );
    assert_eq!(read(&carrier), b"carrier");
    let mut perms = fs::metadata(&carrier).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o644);
    }
    #[cfg(not(unix))]
    perms.set_readonly(false);
    fs::set_permissions(&carrier, perms).unwrap();

    // hard link: replacing the inode would leave the other name stale
    let alias = dir.path().join("alias.bin");
    fs::hard_link(&carrier, &alias).unwrap();
    let err = append::append_files(&carrier, std::slice::from_ref(&src)).unwrap_err();
    assert!(
        matches!(err, FileError::AppendTargetUnsupported { .. }),
        "got {err:?}"
    );
    fs::remove_file(&alias).unwrap();

    // a directory as target
    let sub = dir.path().join("subdir");
    fs::create_dir(&sub).unwrap();
    let err = append::append_files(&sub, std::slice::from_ref(&src)).unwrap_err();
    assert!(
        matches!(err, FileError::AppendTargetUnsupported { .. }),
        "got {err:?}"
    );

    // a directory as source
    let err = append::append_files(&carrier, &[sub]).unwrap_err();
    assert!(matches!(err, FileError::NotAFile(_)), "got {err:?}");
    assert_eq!(read(&carrier), b"carrier");
}

#[cfg(unix)]
#[test]
fn target_permissions_are_preserved_across_an_append() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    write(&carrier, b"carrier");
    write(&src, b"payload");
    fs::set_permissions(&carrier, fs::Permissions::from_mode(0o640)).unwrap();

    append::append_files(&carrier, &[src]).unwrap();
    let mode = fs::metadata(&carrier).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "the append must not change the target's mode");

    // A target created by the append itself is owner-only.
    let fresh = dir.path().join("fresh.bin");
    append::append_files(&fresh, &[dir.path().join("carrier.bin")]).unwrap();
    let mode = fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn cancellation_leaves_the_target_untouched() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("big.bin");
    write(&carrier, b"carrier");
    write(&src, &vec![3u8; 200_000]);
    let before = read(&carrier);

    let err = append::append_files_with(&carrier, &[src], |_| false).unwrap_err();
    assert!(matches!(err, FileError::Cancelled), "got {err:?}");
    assert_eq!(read(&carrier), before);
    only_these(dir.path(), &["carrier.bin", "big.bin"]);
}

#[test]
fn a_plain_file_without_records_is_not_a_chain() {
    let dir = TempDir::new().unwrap();
    let plain = dir.path().join("plain.bin");
    write(&plain, &vec![0x5Au8; 1000]);
    let listed = append::list_append(&plain).unwrap();
    assert!(listed.is_intact());
    assert!(listed.records.is_empty());
    assert_eq!(listed.base_len, 1000);
    assert_eq!(listed.chain_id, "");

    // Nothing to extract: the payload boundary is unknown.
    let out = dir.path().join("out");
    let err = append::extract_original(&plain, &out, false).unwrap_err();
    assert!(matches!(err, FileError::AppendNoRecords(_)), "got {err:?}");
    assert!(!out.exists());

    // Out-of-range record index.
    let err = append::extract_record(&plain, 7, &out, false).unwrap_err();
    assert!(
        matches!(
            err,
            FileError::AppendRecordOutOfRange { index: 7, count: 0 }
        ),
        "got {err:?}"
    );
}

#[test]
fn extraction_refuses_to_overwrite_unless_forced() {
    let dir = TempDir::new().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let src = dir.path().join("src.bin");
    write(&carrier, b"carrier");
    write(&src, b"payload");
    append::append_files(&carrier, &[src]).unwrap();

    let out = dir.path().join("out");
    write(&out, b"do not clobber me");
    let err = append::extract_record(&carrier, 1, &out, false).unwrap_err();
    assert!(matches!(err, FileError::OutputExists(_)), "got {err:?}");
    assert_eq!(read(&out), b"do not clobber me");

    append::extract_record(&carrier, 1, &out, true).unwrap();
    assert_eq!(read(&out), b"payload");
}
