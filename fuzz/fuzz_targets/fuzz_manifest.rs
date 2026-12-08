#![no_main]
//! Fuzz the `omsf` v1 split manifest parser.
//!
//! The parser (`split::parse_manifest`) is private, so the input is written to a
//! manifest file and driven through the real public entry point
//! `ffimzo_files::merge_file`, which reads the manifest, parses it, and plans
//! the part set. The output path is a fixed name in a per-process temp
//! directory and `force` is set, so nothing accumulates across iterations.

use libfuzzer_sys::fuzz_target;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

fn work_dir() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("ffimzo-fuzz-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("create fuzz work dir");
        d
    })
}

fuzz_target!(|data: &[u8]| {
    let dir = work_dir();
    let manifest = dir.join("in.omsf");
    {
        let mut f = std::fs::File::create(&manifest).expect("create manifest");
        f.write_all(data).expect("write manifest");
    }
    let out = dir.join("out.bin");
    let _ = ffimzo_files::merge_file(&manifest, &out, true);
});
