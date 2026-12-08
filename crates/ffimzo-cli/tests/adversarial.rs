//! Real-process exit codes, watchdogs, and Linux RLIMIT_AS resource probes.
//! Python is already required by scripts/cli_acceptance.sh; stdlib only here.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

fn sweep(default_policy: bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut command = Command::new("python3");
    command
        .arg(root.join("scripts/adversarial_parsers.py"))
        .arg(env!("CARGO_BIN_EXE_ffimzo"));
    if default_policy {
        command.arg("--default-policy").arg("--mutations-only");
    }
    let output = command
        .output()
        .expect("python3 is required for CLI adversarial tests");
    assert!(
        output.status.success(),
        "status={}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // Keep raw offset/timing evidence accessible with --nocapture.
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

#[test]
fn bounded_header_mutations_and_default_policy_resource_refusals() {
    sweep(false);
}

#[test]
#[ignore = "slower: header mutation sweep with default KDF ceilings, not test ceilings"]
fn default_policy_header_mutations() {
    sweep(true);
}
