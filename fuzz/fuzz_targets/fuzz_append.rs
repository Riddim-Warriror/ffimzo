#![no_main]
//! Fuzz the `oapx` v1 append-log (chain) parser from WO24.
//!
//! `ffimzo_files::list_append` opens the target, walks the chain backwards from
//! EOF, and — when the tail is not a valid trailer — scans the whole file for
//! trailer magic and links what it finds. That scan-and-link path is entirely
//! attacker-driven, so it is the interesting surface. The file is written to a
//! fixed name in a per-process temp directory.

use libfuzzer_sys::fuzz_target;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

fn work_dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("ffimzo-fuzz-append-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("create fuzz work dir");
        d
    })
}

fuzz_target!(|data: &[u8]| {
    let dir = work_dir();
    let target = dir.join("chain.bin");
    {
        let mut f = std::fs::File::create(&target).expect("create target");
        f.write_all(data).expect("write target");
    }
    let _ = ffimzo_files::list_append(&target);
});
