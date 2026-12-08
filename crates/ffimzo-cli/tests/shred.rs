//! CLI confirmation, logging and destructive opt-in tests; disposable files only.
#![cfg(target_os = "linux")]

use std::fs;
use std::process::{Command, Output};

fn invoke(root: &std::path::Path, file: &std::path::Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ffimzo"))
        .arg("shred")
        .arg("--allowed-root")
        .arg(root)
        .args(flags)
        .arg(file)
        .output()
        .unwrap()
}

#[test]
fn without_yes_is_refused_not_implicitly_confirmed() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    fs::write(&file, b"keep").unwrap();
    let out = invoke(tmp.path(), &file, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("explicit --yes"));
    assert_eq!(fs::read(file).unwrap(), b"keep");
}

#[test]
fn dry_run_overrides_yes_and_json_does_not_leak_contents() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("quoted\"\nname");
    fs::write(&file, b"SECRET-CONTENT-CANARY").unwrap();
    let out = invoke(
        tmp.path(),
        &file,
        &["--dry-run", "--yes", "--overwrite", "--verify"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = String::from_utf8(out.stdout).unwrap();
    assert_eq!(log.lines().count(), 1);
    assert!(log.contains("\"schema\":1"));
    assert!(log.contains("\"outcome\":\"would_delete\""));
    assert!(log.contains("quoted\\\"\\nname"));
    assert!(!log.contains("SECRET-CONTENT-CANARY"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("deleted=0"));
    assert_eq!(fs::read(file).unwrap(), b"SECRET-CONTENT-CANARY");
}

#[test]
fn yes_performs_single_pass_verified_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    fs::write(&file, b"delete only this disposable file").unwrap();
    let out = invoke(tmp.path(), &file, &["--yes", "--overwrite", "--verify"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = String::from_utf8(out.stdout).unwrap();
    assert_eq!(log.lines().count(), 2);
    assert!(log.contains("\"passes_completed\":1"));
    assert!(log.contains("\"verified\":true"));
    assert!(log.contains("\"outcome\":\"deleted\""));
    assert!(!file.exists());
}

#[test]
fn required_root_and_media_help() {
    let no_root = Command::new(env!("CARGO_BIN_EXE_ffimzo"))
        .args(["shred", "--dry-run", "not-a-real-target"])
        .output()
        .unwrap();
    assert!(!no_root.status.success());
    assert!(String::from_utf8_lossy(&no_root.stderr).contains("--allowed-root"));
    let out = Command::new(env!("CARGO_BIN_EXE_ffimzo"))
        .args(["shred", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8(out.stdout).unwrap();
    for required in [
        "ONE random pass",
        "not a security property",
        "SSD",
        "NIST SP 800-88 Rev. 2",
        "unbuilt/untested",
        "JSONL",
    ] {
        assert!(help.contains(required), "{required}");
    }
}
