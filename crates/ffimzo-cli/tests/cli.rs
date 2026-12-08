//! End-to-end tests for the `ffimzo` CLI.
//!
//! These spawn the real built binary (`CARGO_BIN_EXE_ffimzo`) and drive it the
//! way a user would. The password is supplied through `--password-file` because
//! the CLI deliberately has no `--password` argument.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_ffimzo");

/// Fast Argon2id parameters so the CLI tests stay quick — the container *format*
/// is identical to production, only the KDF cost is lowered.
const FAST_KDF: [&str; 6] = [
    "--argon2-memory-kib",
    "64",
    "--argon2-iterations",
    "1",
    "--argon2-parallelism",
    "1",
];

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn ffimzo")
}

fn s(p: &Path) -> &str {
    p.to_str().expect("utf-8 test path")
}

fn write_password_file(dir: &Path) -> PathBuf {
    let p = dir.join("pw.txt");
    fs::write(&p, "s3cret-passphrase\n").unwrap();
    p
}

/// Encrypt `data` into `dir/name` with fast parameters and return its path.
fn make_container(dir: &Path, name: &str, data: &[u8], pw: &Path) -> PathBuf {
    let input = dir.join(format!("{name}.plain"));
    fs::write(&input, data).unwrap();
    let container = dir.join(name);
    let args: Vec<&str> = [
        "encrypt",
        s(&input),
        "-o",
        s(&container),
        "--password-file",
        s(pw),
    ]
    .into_iter()
    .chain(FAST_KDF)
    .collect();
    let enc = run(&args);
    assert!(
        enc.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
    container
}

/// Header offsets used by these tests (AES-256-GCM layout, `H = 64`); see the
/// offset table in `docs/security/03_file_format_v1.md` §2.
const OFF_M_COST: usize = 10;
const OFF_T_COST: usize = 14;
const OFF_PLAINTEXT_LEN: usize = 56;

fn patch(container: &Path, offset: usize, bytes: &[u8]) {
    let mut data = fs::read(container).unwrap();
    data[offset..offset + bytes.len()].copy_from_slice(bytes);
    fs::write(container, data).unwrap();
}

#[test]
fn cli_encrypt_then_decrypt_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.txt");
    let data = b"hello from the CLI integration test\n".repeat(500);
    fs::write(&input, &data).unwrap();
    let pw = write_password_file(dir.path());

    let container = dir.path().join("in.txt.ffimzo");
    let mut enc_args = vec![
        "encrypt",
        s(&input),
        "-o",
        s(&container),
        "--password-file",
        s(&pw),
    ];
    enc_args.extend_from_slice(&FAST_KDF);
    let enc = run(&enc_args);
    assert!(
        enc.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
    assert!(container.exists());

    let output = dir.path().join("out.txt");
    let dec = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&output),
        "--password-file",
        s(&pw),
    ]);
    assert!(
        dec.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(fs::read(&output).unwrap(), data);
}

#[test]
fn cli_xchacha_roundtrip_and_info() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("payload.bin");
    fs::write(&input, vec![7u8; 4096]).unwrap();
    let pw = write_password_file(dir.path());
    let container = dir.path().join("payload.ffimzo");

    let mut enc_args = vec![
        "encrypt",
        s(&input),
        "-o",
        s(&container),
        "--cipher",
        "xchacha20poly1305",
        "--chunk-size",
        "1024",
        "--password-file",
        s(&pw),
    ];
    enc_args.extend_from_slice(&FAST_KDF);
    let enc = run(&enc_args);
    assert!(
        enc.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );

    let info = run(&["info", s(&container)]);
    let text = String::from_utf8_lossy(&info.stdout);
    assert!(info.status.success(), "info failed: {text}");
    assert!(text.contains("XChaCha20-Poly1305"), "info output: {text}");
    assert!(
        text.contains("size consistent:  true"),
        "info output: {text}"
    );
    // 4096 bytes / 1024 chunk => 4 chunks.
    assert!(text.contains("chunks:           4"), "info output: {text}");

    let output = dir.path().join("payload.out");
    let dec = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&output),
        "--password-file",
        s(&pw),
    ]);
    assert!(
        dec.status.success(),
        "{}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(fs::read(&output).unwrap(), vec![7u8; 4096]);
}

#[test]
fn cli_hash_known_answer() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("abc.txt");
    fs::write(&f, "abc").unwrap();
    let out = run(&["hash", "--algorithm", "sha256", s(&f)]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.starts_with("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        "got {text}"
    );
}

#[test]
fn cli_wrong_password_exits_2_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.txt");
    fs::write(&input, b"data data data").unwrap();
    let pw = write_password_file(dir.path());
    let container = dir.path().join("in.ffimzo");
    let mut enc_args = vec![
        "encrypt",
        s(&input),
        "-o",
        s(&container),
        "--password-file",
        s(&pw),
    ];
    enc_args.extend_from_slice(&FAST_KDF);
    assert!(run(&enc_args).status.success());

    let wrong = dir.path().join("wrong.txt");
    fs::write(&wrong, "not the password\n").unwrap();
    let output = dir.path().join("should-not-exist.txt");
    let dec = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&output),
        "--password-file",
        s(&wrong),
    ]);
    assert_eq!(dec.status.code(), Some(2), "expected exit code 2");
    assert!(!output.exists(), "no plaintext output on failure");
}

#[test]
fn cli_refuses_to_overwrite_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.txt");
    fs::write(&input, b"data").unwrap();
    let pw = write_password_file(dir.path());
    let container = dir.path().join("in.ffimzo");
    let args: Vec<&str> = [
        "encrypt",
        s(&input),
        "-o",
        s(&container),
        "--password-file",
        s(&pw),
    ]
    .into_iter()
    .chain(FAST_KDF)
    .collect();
    assert!(run(&args).status.success());
    let second = run(&args);
    assert!(!second.status.success(), "second run must refuse");
    let text = String::from_utf8_lossy(&second.stderr);
    assert!(text.contains("already exists"), "stderr: {text}");
}

#[test]
fn cli_genpass_length_and_entropy_report() {
    let out = run(&["genpass", "--length", "24", "--charset", "alnum"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.trim();
    assert_eq!(line.chars().count(), 24, "generated: {line}");
    assert!(line.chars().all(|c| c.is_ascii_alphanumeric()));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("bits of entropy"), "stderr: {stderr}");
}

#[test]
fn cli_has_no_password_argument() {
    // A password must never be accepted on the command line.
    let out = run(&["decrypt", "whatever.ffimzo", "--password", "hunter2"]);
    assert!(!out.status.success(), "a --password flag must not exist");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("unexpected argument") || text.contains("unrecognized"),
        "stderr: {text}"
    );
}

// ---------------------------------------------------------------------------
// Phase 5 security review regressions (docs/security/05_phase5_review.md).
// ---------------------------------------------------------------------------

/// F1: a hostile `t_cost` used to buy an unbounded CPU grind *before* any tag
/// could be checked. It must now be a fast, clearly-labelled policy refusal that
/// names the offending value, the limit and the override.
#[test]
fn cli_refuses_over_policy_kdf_cost_and_names_the_override() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(dir.path(), "hostile_t.ffimzo", &[1u8; 1000], &pw);
    patch(&container, OFF_T_COST, &u32::MAX.to_le_bytes());

    let out = dir.path().join("hostile_t.out");
    let start = Instant::now();
    let dec = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&out),
        "--password-file",
        s(&pw),
    ]);
    let elapsed = start.elapsed();
    let stderr = String::from_utf8_lossy(&dec.stderr);

    assert_eq!(
        dec.status.code(),
        Some(3),
        "expected the policy-refusal exit code 3, stderr: {stderr}"
    );
    assert!(stderr.contains("t_cost"), "must name the field: {stderr}");
    assert!(
        stderr.contains("4294967295"),
        "must name the value: {stderr}"
    );
    assert!(
        stderr.contains("64 passes"),
        "must name the limit: {stderr}"
    );
    assert!(
        stderr.contains("--allow-kdf-cost"),
        "must name the override: {stderr}"
    );
    assert!(
        !out.exists(),
        "a refused container must not produce an output file"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "the refusal must be free, took {elapsed:?}"
    );
}

/// F2: an enormous `m_cost` (up to 4 TiB) is refused the same way, with no
/// allocation attempt.
#[test]
fn cli_refuses_over_policy_memory_cost() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(dir.path(), "hostile_m.ffimzo", &[1u8; 1000], &pw);
    patch(&container, OFF_M_COST, &u32::MAX.to_le_bytes());

    let out = dir.path().join("hostile_m.out");
    let dec = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&out),
        "--password-file",
        s(&pw),
    ]);
    let stderr = String::from_utf8_lossy(&dec.stderr);
    assert_eq!(dec.status.code(), Some(3), "stderr: {stderr}");
    assert!(stderr.contains("m_cost"), "{stderr}");
    assert!(stderr.contains("1048576 KiB"), "{stderr}");
    assert!(!out.exists());
}

/// The opt-out must really opt out (and say so): with `--allow-kdf-cost` the same
/// over-policy file reaches the KDF and fails for the *real* reason —
/// authentication — because the header is folded into the AAD.
#[test]
fn cli_allow_kdf_cost_opts_out_and_then_fails_authentication() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(dir.path(), "over.ffimzo", &[2u8; 1000], &pw);
    // 100 passes: over the default ceiling of 64, cheap enough to actually derive.
    patch(&container, OFF_T_COST, &100u32.to_le_bytes());
    let out = dir.path().join("over.out");

    let refused = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&out),
        "--password-file",
        s(&pw),
    ]);
    assert_eq!(
        refused.status.code(),
        Some(3),
        "100 passes must be refused by the default policy"
    );
    assert!(!out.exists());

    let allowed = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&out),
        "--password-file",
        s(&pw),
        "--allow-kdf-cost",
    ]);
    let stderr = String::from_utf8_lossy(&allowed.stderr);
    assert_eq!(
        allowed.status.code(),
        Some(2),
        "with the ceiling lifted the file must fail authentication, stderr: {stderr}"
    );
    assert!(
        stderr.contains("--allow-kdf-cost"),
        "the opt-out must warn that it was used: {stderr}"
    );
    assert!(!out.exists());
}

/// F4: `info` must describe a crafted header — including one whose declared
/// plaintext cannot fit in the file — without panicking (this is a debug build,
/// so overflow checks are on) and without running the KDF.
#[test]
fn cli_info_survives_and_flags_a_crafted_header() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());

    let huge = make_container(dir.path(), "huge.ffimzo", &[3u8; 1000], &pw);
    patch(&huge, OFF_PLAINTEXT_LEN, &u64::MAX.to_le_bytes());
    let info = run(&["info", s(&huge)]);
    let text = String::from_utf8_lossy(&info.stdout);
    assert!(
        info.status.success(),
        "info must not fail on a hostile header: {text}"
    );
    assert!(text.contains("18446744073709551615"), "{text}");
    assert!(
        text.contains("declared plaintext_len cannot fit in this file"),
        "{text}"
    );
    assert!(text.contains("size consistent:  false"), "{text}");
    assert!(
        text.contains("kdf cost policy:  within the default limits"),
        "the KDF parameters are within policy here, and are reported: {text}"
    );

    let hostile = make_container(dir.path(), "hostile_cost.ffimzo", &[3u8; 1000], &pw);
    patch(&hostile, OFF_M_COST, &u32::MAX.to_le_bytes());
    let start = Instant::now();
    let info = run(&["info", s(&hostile)]);
    let text = String::from_utf8_lossy(&info.stdout);
    assert!(info.status.success(), "{text}");
    assert!(text.contains("EXCEEDS the default limits"), "{text}");
    assert!(text.contains("1048576 KiB"), "{text}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "info must never run the KDF"
    );
}

/// A healthy container must still report positively on every line.
#[test]
fn cli_info_reports_a_healthy_container() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(dir.path(), "ok.ffimzo", &[4u8; 5000], &pw);
    let info = run(&["info", s(&container)]);
    let text = String::from_utf8_lossy(&info.stdout);
    assert!(info.status.success(), "{text}");
    assert!(text.contains("declared len fits: yes"), "{text}");
    assert!(
        text.contains("kdf cost policy:  within the default limits"),
        "{text}"
    );
    assert!(text.contains("size consistent:  true"), "{text}");
}

/// F3 regression at the process level: `SIGKILL` a decrypt mid-stream and assert
/// the destination directory gains **no** entry — no target file, and no temp file
/// holding unauthenticated plaintext. "Mid-stream" is verified by watching the
/// child's read counter pass the header, not by sleeping and hoping.
#[cfg(target_os = "linux")]
#[test]
fn cli_sigkill_mid_stream_leaves_no_directory_entry() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(
        dir.path(),
        "big.ffimzo",
        &vec![0xABu8; 4 * 1024 * 1024],
        &pw,
    );

    let dest = dir.path().join("dest");
    fs::create_dir(&dest).unwrap();
    let target = dest.join("target.bin");

    let mut child = Command::new(BIN)
        .args([
            "decrypt",
            s(&container),
            "-o",
            s(&target),
            "--password-file",
            s(&pw),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn decrypt");
    let pid = child.id();

    wait_until_streaming(pid, &mut child);

    // SAFETY: plain kill(2) on a child this process spawned.
    unsafe {
        libc::kill(i32::try_from(pid).expect("pid fits in i32"), libc::SIGKILL);
    }
    let status = child.wait().unwrap();
    assert!(!status.success(), "the child must have been killed");

    assert!(!target.exists(), "no target file may appear");
    assert_eq!(
        dir_entries(&dest),
        Vec::<String>::new(),
        "a killed decrypt must leave no directory entry at all"
    );
}

/// The named fallback (the path taken when a filesystem has no `O_TMPFILE`) puts
/// the temp file in a private per-run directory; a catchable signal must remove
/// both, leaving the destination directory empty.
#[cfg(target_os = "linux")]
#[test]
fn cli_sigterm_removes_the_fallback_temp_directory() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(
        dir.path(),
        "big2.ffimzo",
        &vec![0xCDu8; 4 * 1024 * 1024],
        &pw,
    );

    let dest = dir.path().join("dest2");
    fs::create_dir(&dest).unwrap();
    let target = dest.join("target.bin");

    let mut child = Command::new(BIN)
        .args([
            "decrypt",
            s(&container),
            "-o",
            s(&target),
            "--password-file",
            s(&pw),
            "--temp-mode",
            "named",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn decrypt");
    let pid = child.id();

    // In `named` mode the private directory appearing *is* the mid-stream marker,
    // which makes this test deterministic.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut temp_dir_seen = false;
    while Instant::now() < deadline {
        if dir_entries(&dest)
            .iter()
            .any(|entry| entry.starts_with(".ffimzo-tmp-"))
        {
            temp_dir_seen = true;
            break;
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        temp_dir_seen,
        "the named fallback must create its private directory"
    );

    // SAFETY: plain kill(2) on a child this process spawned.
    unsafe {
        libc::kill(i32::try_from(pid).expect("pid fits in i32"), libc::SIGTERM);
    }
    let status = child.wait().unwrap();
    assert!(!status.success(), "the child must have died of the signal");

    assert_eq!(
        dir_entries(&dest),
        Vec::<String>::new(),
        "the signal handler must remove the private directory and the temp file"
    );
    assert!(!target.exists());
}

/// Wait until the child process has read past the 64-byte header, i.e. is
/// decrypting the body. Reads the read counter from `/proc/<pid>/io`.
#[cfg(target_os = "linux")]
fn wait_until_streaming(pid: u32, child: &mut std::process::Child) {
    let io_path = format!("/proc/{pid}/io");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&io_path) {
            let read_bytes: u64 = text
                .lines()
                .find_map(|line| line.strip_prefix("rchar: "))
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(0);
            if read_bytes > 512 * 1024 {
                return;
            }
        }
        if child.try_wait().unwrap().is_some() {
            panic!("the decrypt finished before we could kill it mid-stream");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("the decrypt never reached the body");
}

/// Sorted names of the entries in `dir`.
fn dir_entries(dir: &Path) -> Vec<String> {
    let mut entries: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    entries
}

// ---------------------------------------------------------------------------
// Phase 5 re-review regressions: non-regular inputs (D1), the output-size
// policy, and the `--max-kdf-work` interaction (D4).
// ---------------------------------------------------------------------------

/// Feed `bytes` to the binary through `/dev/stdin` on a **real pipe** (no temp
/// file anywhere) and return its output.
///
/// A write error is ignored on purpose: a run that is *supposed* to exit early
/// (a policy refusal) may close the pipe before the write finishes, and the
/// assertions judge the exit status and the output, not the write.
fn run_with_pipe(args: &[&str], bytes: &[u8]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ffimzo");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let _ = stdin.write_all(bytes);
    drop(stdin); // EOF for the child
    child.wait_with_output().expect("wait for ffimzo")
}

/// D1 regression: a container on a **pipe** must decrypt, as it did before the
/// free-size pre-checks were added. A pipe's `st_size` is 0, so the check used to
/// refuse it with "declared plaintext length 4096 bytes cannot fit in this 0-byte
/// file" (exit 1).
#[test]
fn cli_decrypts_a_container_from_a_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let data = b"piped plaintext\n".repeat(300);
    let container = make_container(dir.path(), "piped.ffimzo", &data, &pw);
    let bytes = fs::read(&container).unwrap();

    let out = dir.path().join("from-pipe.out");
    let dec = run_with_pipe(
        &[
            "decrypt",
            "/dev/stdin",
            "-o",
            s(&out),
            "--password-file",
            s(&pw),
        ],
        &bytes,
    );
    let stderr = String::from_utf8_lossy(&dec.stderr);
    assert!(dec.status.success(), "stderr: {stderr}");
    assert_eq!(fs::read(&out).unwrap(), data);
    // The unavailability of the size pre-check for a stream is stated, not left
    // implicit.
    assert!(
        stderr.contains("not a regular file"),
        "a non-regular input must say so on stderr: {stderr}"
    );
    assert!(
        stderr.contains("KDF cost policy"),
        "the note must say what still applies: {stderr}"
    );
}

/// The same input class through a **FIFO** (a second kind of non-regular input).
#[cfg(target_os = "linux")]
#[test]
fn cli_decrypts_a_container_from_a_fifo() {
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let data = b"fifo plaintext\n".repeat(200);
    let container = make_container(dir.path(), "fifo.ffimzo", &data, &pw);
    let bytes = fs::read(&container).unwrap();

    let fifo = dir.path().join("in.fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo(2) on a path this test just built inside its own tempdir.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");

    let writer = write_to_fifo(&fifo, &bytes, Duration::from_secs(20));
    let out = dir.path().join("from-fifo.out");
    let dec = run(&[
        "decrypt",
        s(&fifo),
        "-o",
        s(&out),
        "--password-file",
        s(&pw),
    ]);
    assert!(writer.join().is_ok(), "the fifo writer thread failed");

    let stderr = String::from_utf8_lossy(&dec.stderr);
    assert!(dec.status.success(), "stderr: {stderr}");
    assert_eq!(fs::read(&out).unwrap(), data);
}

/// Open `fifo` for writing (waiting for a reader, bounded) and write `bytes` into
/// it, on a thread.
///
/// `O_NONBLOCK` is used so a regression in the binary can never hang the test on
/// `open(2)`: a missing reader is `ENXIO`, retried until the deadline.
#[cfg(target_os = "linux")]
fn write_to_fifo(fifo: &Path, bytes: &[u8], timeout: Duration) -> std::thread::JoinHandle<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let fifo = fifo.to_path_buf();
    let bytes = bytes.to_vec();
    std::thread::spawn(move || {
        let deadline = Instant::now() + timeout;
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo)
            {
                Ok(mut file) => {
                    let _ = file.write_all(&bytes);
                    return;
                }
                // ENXIO: no reader yet — keep waiting.
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {}
                Err(e) => panic!("cannot open {} for writing: {e}", fifo.display()),
            }
            assert!(
                Instant::now() < deadline,
                "the binary never opened the fifo for reading"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    })
}

/// D1's security half: a **stream** must still be bounded. The two container-size
/// pre-checks cannot run, but the KDF cost policy (F1/F2) and authentication must
/// still refuse exactly as they do for a file — with no output written either way.
#[test]
fn cli_piped_input_still_refuses_a_wrong_password_a_tamper_and_a_hostile_cost() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let wrong = dir.path().join("wrong.txt");
    fs::write(&wrong, "not the password\n").unwrap();

    let container = make_container(dir.path(), "piped.ffimzo", &[6u8; 4000], &pw);
    let bytes = fs::read(&container).unwrap();

    let mut tampered = bytes.clone();
    tampered[64] ^= 0x01; // first ciphertext byte

    let mut hostile = bytes.clone();
    hostile[OFF_T_COST..OFF_T_COST + 4].copy_from_slice(&u32::MAX.to_le_bytes());

    let cases: [(&str, &[u8], &Path, i32); 3] = [
        ("wrong password", &bytes, &wrong, 2),
        ("tampered byte", &tampered, &pw, 2),
        ("hostile t_cost", &hostile, &pw, 3),
    ];
    for (name, input, pw_file, expected) in cases {
        let out = dir.path().join(format!("refused-{expected}.out"));
        let dec = run_with_pipe(
            &[
                "decrypt",
                "/dev/stdin",
                "-o",
                s(&out),
                "--password-file",
                s(pw_file),
            ],
            input,
        );
        let stderr = String::from_utf8_lossy(&dec.stderr);
        assert_eq!(
            dec.status.code(),
            Some(expected),
            "{name}: wrong exit code, stderr: {stderr}"
        );
        assert!(!out.exists(), "{name}: nothing may be written on a refusal");
        if expected == 3 {
            assert!(
                stderr.contains("t_cost") && stderr.contains("64 passes"),
                "{name}: the policy refusal must name the field and limit: {stderr}"
            );
        }
        let _ = fs::remove_file(&out);
    }
}

/// The output-size policy (the disk axis of the F1/F2 resource defect): a
/// container that declares more plaintext than the destination filesystem has
/// free space is refused before any key is derived and before a byte is written.
/// `procfs` reports zero free space, which makes the test independent of this
/// host's disk usage.
#[cfg(target_os = "linux")]
#[test]
fn cli_refuses_an_output_the_destination_cannot_hold() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(dir.path(), "big.ffimzo", &[7u8; 5000], &pw);
    let dest = "/proc/self/ffimzo-must-not-appear.out";
    assert!(!Path::new(dest).exists());

    let refused = run(&[
        "decrypt",
        s(&container),
        "-o",
        dest,
        "--password-file",
        s(&pw),
    ]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(3), "stderr: {stderr}");
    assert!(
        stderr.contains("output-size policy") && stderr.contains("0 bytes are free"),
        "the refusal must name the policy and the free space: {stderr}"
    );
    assert!(
        stderr.contains("--allow-low-disk"),
        "must name the override: {stderr}"
    );
    assert!(!Path::new(dest).exists(), "nothing may be created");

    // The opt-out really opts out: the same destination is no longer refused by
    // the policy (it then fails for a real reason — the write itself).
    let allowed = run(&[
        "decrypt",
        s(&container),
        "-o",
        dest,
        "--password-file",
        s(&pw),
        "--allow-low-disk",
    ]);
    let stderr = String::from_utf8_lossy(&allowed.stderr);
    assert_ne!(
        allowed.status.code(),
        Some(3),
        "the opt-out must remove the policy refusal: {stderr}"
    );
    assert!(
        stderr.contains("--allow-low-disk"),
        "the opt-out must warn that it was used: {stderr}"
    );
}

/// D4: the combined work budget (`m_cost × t_cost`) is the bound that actually
/// caps wall-clock time, and it is now settable (`--max-kdf-work`). Raising
/// `--max-kdf-memory` **alone** must therefore not admit a header that is over the
/// budget — and the refusal must name the product, not a misleading memory
/// ceiling. The help text says exactly this.
#[test]
fn cli_work_budget_bounds_what_max_kdf_memory_alone_cannot_raise() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let container = make_container(dir.path(), "wide.ffimzo", &[5u8; 1000], &pw);
    // 4 GiB in a single pass: 4194304 KiB-passes of work — over the default
    // 2 GiB-pass budget, while `m_cost` alone stays inside a u32.
    patch(&container, OFF_M_COST, &4_194_304u32.to_le_bytes());
    let out = dir.path().join("wide.out");

    let default_run = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&out),
        "--password-file",
        s(&pw),
    ]);
    let stderr = String::from_utf8_lossy(&default_run.stderr);
    assert_eq!(default_run.status.code(), Some(3), "stderr: {stderr}");
    assert!(
        stderr.contains("m_cost 4194304 KiB exceeds the 1048576 KiB limit"),
        "with no flags the memory ceiling refuses it first: {stderr}"
    );

    // Raising the memory ceiling alone leaves the work budget in force.
    let raised = run(&[
        "decrypt",
        s(&container),
        "-o",
        s(&out),
        "--password-file",
        s(&pw),
        "--max-kdf-memory",
        "8388608",
    ]);
    let stderr = String::from_utf8_lossy(&raised.stderr);
    assert_eq!(raised.status.code(), Some(3), "stderr: {stderr}");
    assert!(
        stderr.contains("m_cost * t_cost 4194304 KiB-passes"),
        "the work budget must be the named bound: {stderr}"
    );
    assert!(
        stderr.contains("2097152 KiB-passes limit"),
        "the work budget's default must be named: {stderr}"
    );
    assert!(
        stderr.contains("--max-kdf-work"),
        "must name the flag that raises it: {stderr}"
    );
    assert!(!out.exists());
}

/// `--help` must state the exit-code contract and the non-regular-input caveat:
/// the same facts the docs carry.
#[test]
fn cli_help_states_the_exit_code_contract_and_the_stream_caveat() {
    let out = run(&["decrypt", "--help"]);
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("max-kdf-work"), "help: {help}");
    assert!(help.contains("allow-low-disk"), "help: {help}");
    assert!(
        help.contains("pipe") && help.contains("pre-checks are unavailable"),
        "help must state the stream caveat: {help}"
    );

    let top = run(&["--help"]);
    let top_help = String::from_utf8_lossy(&top.stdout);
    assert!(
        top_help.contains("Exit codes") && top_help.contains("reader policy"),
        "top-level help must state the exit-code contract: {top_help}"
    );
}

// ---------------------------------------------------------------------------
// Split / merge (`omsf` v1 — ffimzo's own format).
// ---------------------------------------------------------------------------

/// Split then merge through the real binary, byte for byte, with a unicode name
/// and a small part size that actually produces many parts.
#[test]
fn cli_split_then_merge_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let name = "données-🗿.bin";
    let input = dir.path().join(name);
    fs::write(&input, &data).unwrap();

    let split = run(&["split", s(&input), "--part-size", "1K"]);
    assert!(
        split.status.success(),
        "split failed: {}",
        String::from_utf8_lossy(&split.stderr)
    );
    let manifest = dir.path().join(format!("{name}.omsf"));
    assert!(manifest.exists(), "the default manifest must be written");
    // 1 KiB parts over a 5000-byte file = 5 parts.
    let part_files: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".part"))
        .collect();
    assert_eq!(part_files.len(), 5, "expected 5 part files");

    // Remove the original so the default merge output is not pre-existing.
    fs::remove_file(&input).unwrap();
    let merge = run(&["merge", s(&manifest)]);
    assert!(
        merge.status.success(),
        "merge failed: {}",
        String::from_utf8_lossy(&merge.stderr)
    );
    // Default output is the recorded original name, beside the manifest.
    assert_eq!(fs::read(&input).unwrap(), data, "round trip must be exact");
}

/// A missing part fails with a non-zero exit and no output file.
#[test]
fn cli_merge_missing_part_fails_with_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, vec![9u8; 500]).unwrap();
    let manifest = dir.path().join("in.bin.omsf");
    assert!(run(&["split", s(&input), "--part-size", "1K"])
        .status
        .success());

    fs::remove_file(dir.path().join("in.bin.omsf.part001")).unwrap();
    let out = dir.path().join("out.bin");
    let merge = run(&["merge", s(&manifest), "-o", s(&out)]);
    assert!(!merge.status.success());
    let stderr = String::from_utf8_lossy(&merge.stderr);
    assert!(stderr.contains("missing part 1"), "stderr: {stderr}");
    assert!(!out.exists(), "no output on a failed merge");
}

/// A tampered part fails naming the part, with no output file.
#[test]
fn cli_merge_tampered_part_fails_naming_the_part() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, vec![3u8; 500]).unwrap();
    let manifest = dir.path().join("in.bin.omsf");
    assert!(run(&["split", s(&input), "--part-size", "1K"])
        .status
        .success());

    let p1 = dir.path().join("in.bin.omsf.part001");
    let mut bytes = fs::read(&p1).unwrap();
    bytes[0] ^= 0x01;
    fs::write(&p1, &bytes).unwrap();

    let out = dir.path().join("out.bin");
    let merge = run(&["merge", s(&manifest), "-o", s(&out)]);
    assert!(!merge.status.success());
    let stderr = String::from_utf8_lossy(&merge.stderr);
    assert!(
        stderr.contains("part 1 failed verification"),
        "stderr: {stderr}"
    );
    assert!(!out.exists());
}

/// The part-size floor and the overwrite guard are enforced by the CLI.
#[test]
fn cli_split_floor_and_overwrite_guard() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, vec![1u8; 200]).unwrap();

    let too_small = run(&["split", s(&input), "--part-size", "16"]);
    assert!(!too_small.status.success());
    let stderr = String::from_utf8_lossy(&too_small.stderr);
    assert!(stderr.contains("below the minimum"), "stderr: {stderr}");

    assert!(run(&["split", s(&input), "--part-size", "1K"])
        .status
        .success());
    let again = run(&["split", s(&input), "--part-size", "1K"]);
    assert!(!again.status.success());
    assert!(
        String::from_utf8_lossy(&again.stderr).contains("already exists"),
        "the second split must refuse to clobber"
    );
    // --force makes it succeed.
    assert!(run(&["split", s(&input), "--part-size", "1K", "--force"])
        .status
        .success());
}

// ---------------------------------------------------------------------------
// WO24: append (oapx v1) and decoy generation
// ---------------------------------------------------------------------------

/// `ffimzo append` round-trips through its own CLI surface, and its help text
/// states the non-compatibility honestly.
#[test]
fn cli_append_round_trips_and_lists() {
    let dir = tempfile::tempdir().unwrap();
    let carrier = dir.path().join("carrier.bin");
    let one = dir.path().join("one.enc");
    let two = dir.path().join("two.txt");
    fs::write(&carrier, b"carrier payload").unwrap();
    fs::write(&one, b"appended-one").unwrap();
    fs::write(&two, b"two\n").unwrap();

    let help = run(&["append", "--help"]);
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(
        text.contains("NOT compatible with Omziff's appending feature"),
        "help must state the non-compatibility: {text}"
    );
    assert!(
        text.contains("docs/reverse_engineering/07_formats_and_features.md"),
        "help must cite the evidence: {text}"
    );

    let ap = run(&["append", s(&carrier), s(&one), s(&two)]);
    assert!(
        ap.status.success(),
        "append failed: {}",
        String::from_utf8_lossy(&ap.stderr)
    );
    assert!(String::from_utf8_lossy(&ap.stdout).contains("Appended 2 file(s)"));

    let list = run(&["append", "--list", s(&carrier)]);
    assert!(list.status.success());
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(text.contains("status:  intact"), "{text}");
    assert!(
        text.contains("one.enc") && text.contains("two.txt"),
        "{text}"
    );

    // Extract the original payload and one record; compare bytes.
    let original = dir.path().join("original.out");
    assert!(run(&[
        "append",
        s(&carrier),
        "--extract",
        "--original",
        "-o",
        s(&original)
    ])
    .status
    .success());
    assert_eq!(fs::read(&original).unwrap(), b"carrier payload");

    let rec = dir.path().join("rec1.out");
    assert!(run(&[
        "append",
        s(&carrier),
        "--extract",
        "--index",
        "1",
        "-o",
        s(&rec)
    ])
    .status
    .success());
    assert_eq!(fs::read(&rec).unwrap(), b"appended-one");

    // A tampered payload makes --list fail with exit 1 and extracts nothing.
    let mut bytes = fs::read(&carrier).unwrap();
    let offset = 15; // after the 15-byte original payload
    bytes[offset] ^= 1;
    fs::write(&carrier, &bytes).unwrap();
    let bad = run(&["append", "--list", s(&carrier)]);
    assert!(!bad.status.success(), "a tampered chain must exit non-zero");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("modified since"),
        "stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
    let refused = dir.path().join("refused.out");
    let ex = run(&[
        "append",
        s(&carrier),
        "--extract",
        "--index",
        "1",
        "-o",
        s(&refused),
    ]);
    assert!(!ex.status.success());
    assert!(
        !refused.exists(),
        "no output may be published from a bad digest"
    );
}

/// The CLI refuses impossible mode combinations instead of guessing.
#[test]
fn cli_append_mode_validation() {
    let dir = tempfile::tempdir().unwrap();
    let carrier = dir.path().join("carrier.bin");
    fs::write(&carrier, b"x").unwrap();

    assert!(run(&["append", "--list", s(&carrier)]).status.success());
    assert!(
        !run(&["append", s(&carrier)]).status.success(),
        "no sources"
    );
    assert!(
        !run(&["append", s(&carrier), "--extract"]).status.success(),
        "no selector"
    );
    assert!(
        !run(&["append", s(&carrier), "--extract", "--original"])
            .status
            .success(),
        "no output path"
    );
    assert!(
        !run(&[
            "append",
            "--list",
            s(&carrier),
            "--extract",
            "--original",
            "-o",
            "x"
        ])
        .status
        .success(),
        "--list and --extract are exclusive"
    );
}

/// `ffimzo decoy` is a dry run by default, writes only with --yes, and its help
/// says what it is not.
#[test]
fn cli_decoy_dry_run_then_write() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("decoys");
    fs::create_dir(&root).unwrap();

    let help = run(&["decoy", "--help"]);
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(
        text.contains("OBFUSCATION, NOT ENCRYPTION"),
        "help must label it honestly: {text}"
    );

    let dry = run(&[
        "decoy",
        "--root",
        s(&root),
        "--count",
        "3",
        "--min-size",
        "1K",
        "--max-size",
        "2K",
    ]);
    assert!(dry.status.success());
    assert!(String::from_utf8_lossy(&dry.stdout).contains("Dry run"));
    assert_eq!(
        fs::read_dir(&root).unwrap().count(),
        0,
        "dry run writes nothing"
    );

    let wrote = run(&[
        "decoy",
        "--root",
        s(&root),
        "--count",
        "3",
        "--min-size",
        "1K",
        "--max-size",
        "2K",
        "--yes",
    ]);
    assert!(
        wrote.status.success(),
        "decoy write failed: {}",
        String::from_utf8_lossy(&wrote.stderr)
    );
    assert_eq!(fs::read_dir(&root).unwrap().count(), 3);
    let manifest = dir.path().join("decoys.decoy-manifest");
    assert!(
        manifest.exists(),
        "the manifest must be written beside the directory"
    );
    let text = fs::read_to_string(&manifest).unwrap();
    assert!(text.starts_with("omziff-modern decoy manifest v1"));
    assert!(text.contains("obfuscation only"), "{text}");

    // Removing the set deletes exactly what the manifest lists.
    let removed = run(&["decoy", "--remove", s(&manifest)]);
    assert!(removed.status.success());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
}

// --- randbytes (WO28) -------------------------------------------------------

#[test]
fn cli_randbytes_hex_length_charset_and_two_runs_differ() {
    let a = run(&["randbytes", "--bytes", "32", "--hex"]);
    assert!(a.status.success(), "{}", String::from_utf8_lossy(&a.stderr));
    let text = String::from_utf8(a.stdout.clone()).expect("hex is ASCII");
    let trimmed = text.trim_end();
    assert_eq!(trimmed.len(), 64, "32 bytes -> 64 hex chars: {text:?}");
    assert!(
        trimmed
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "lowercase hex only: {text:?}"
    );

    let b = run(&["randbytes", "--bytes", "32", "--hex"]);
    assert_ne!(a.stdout, b.stdout, "two runs must differ");
}

#[test]
fn cli_randbytes_base64_length_and_padding() {
    // 16 bytes -> 24 Base64 chars (no padding); 17 bytes -> 24 with one '='.
    let a = run(&["randbytes", "--bytes", "16", "--base64"]);
    assert!(a.status.success());
    assert_eq!(a.stdout.trim_ascii_end().len(), 24, "16 bytes -> 24 chars");

    let b = run(&["randbytes", "--bytes", "17", "--base64"]);
    let text = String::from_utf8(b.stdout).unwrap();
    let trimmed = text.trim_end();
    assert_eq!(trimmed.len(), 24);
    assert!(
        trimmed.ends_with('='),
        "17 bytes -> one '=' pad: {trimmed:?}"
    );
    assert!(trimmed
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'='));
}

#[test]
fn cli_randbytes_raw_file_writes_atomically_and_refuses_to_clobber() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("noise.bin");

    let first = run(&["randbytes", "--bytes", "4096", "-o", s(&out)]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(fs::metadata(&out).unwrap().len(), 4096);
    // Exactly the target and no stray temp survive a successful write.
    assert_eq!(dir_entries(dir.path()), vec!["noise.bin".to_string()]);

    // Without --force the existing file is refused and left unchanged.
    let before = fs::read(&out).unwrap();
    let refused = run(&["randbytes", "--bytes", "4096", "-o", s(&out)]);
    assert!(!refused.status.success(), "a clobber must be refused");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("already exists"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(
        fs::read(&out).unwrap(),
        before,
        "refused write must not touch it"
    );
    assert_eq!(dir_entries(dir.path()), vec!["noise.bin".to_string()]);

    // With --force it is replaced.
    let forced = run(&["randbytes", "--bytes", "8", "-o", s(&out), "--force"]);
    assert!(forced.status.success());
    assert_eq!(fs::metadata(&out).unwrap().len(), 8);
    assert_eq!(dir_entries(dir.path()), vec!["noise.bin".to_string()]);
}

#[test]
fn cli_randbytes_count_writes_indexed_files() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("out.bin");
    let out = run(&[
        "randbytes",
        "--bytes",
        "16",
        "--hex",
        "--count",
        "3",
        "-o",
        s(&base),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        dir_entries(dir.path()),
        vec![
            "out.001.bin".to_string(),
            "out.002.bin".to_string(),
            "out.003.bin".to_string()
        ]
    );
    for name in ["out.001.bin", "out.002.bin", "out.003.bin"] {
        assert_eq!(fs::metadata(dir.path().join(name)).unwrap().len(), 32);
    }
}

#[test]
fn cli_randbytes_enforces_the_caps() {
    // Over the per-output cap.
    let over = run(&["randbytes", "--bytes", "17M", "--hex"]);
    assert!(!over.status.success());
    assert!(
        String::from_utf8_lossy(&over.stderr).contains("exceeds the limit"),
        "{}",
        String::from_utf8_lossy(&over.stderr)
    );
    // Zero bytes is refused.
    let zero = run(&["randbytes", "--bytes", "0"]);
    assert!(!zero.status.success());
    // Over the count cap.
    let many = run(&["randbytes", "--bytes", "1", "--count", "300"]);
    assert!(!many.status.success());
}

#[test]
fn cli_randbytes_defaults_to_stdout() {
    // No -o: the encoded record goes to stdout (so it pipes).
    let out = run(&["randbytes", "--bytes", "8", "--hex"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        text.trim_end().len(),
        16,
        "8 bytes -> 16 hex chars on stdout"
    );
    // The help must say plainly it is a byte generator, not a KDF.
    let help = run(&["randbytes", "--help"]);
    let htext = String::from_utf8_lossy(&help.stdout);
    assert!(
        htext.contains("BYTE GENERATOR, not a key-derivation function"),
        "help must state the scope: {htext}"
    );
}

// --- WO32b: product-rename extension policy ---------------------------------

/// A new write defaults to `.ffimzo`; reads and output-name stripping recognise
/// **both** `.ffimzo` and the legacy `.omziff`, case-insensitively. (The wire
/// format is unchanged: a container carries no extension.)
#[test]
fn cli_default_output_extension_is_ffimzo_and_strips_both() {
    let dir = tempfile::tempdir().unwrap();
    let pw = write_password_file(dir.path());
    let payload = b"extension-policy payload\n".repeat(50);

    // 1. With no `-o`, the default output is `<input>.ffimzo`.
    let input = dir.path().join("plain.bin");
    fs::write(&input, &payload).unwrap();
    let mut args = vec!["encrypt", s(&input), "--password-file", s(&pw)];
    args.extend_from_slice(&FAST_KDF);
    let enc = run(&args);
    assert!(
        enc.status.success(),
        "default encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
    let default_container = dir.path().join("plain.bin.ffimzo");
    assert!(
        default_container.exists(),
        "the default output extension must be `.ffimzo`"
    );

    // 2. Decrypt with no `-o` strips the current `.ffimzo` suffix.
    fs::remove_file(&input).unwrap();
    let dec = run(&["decrypt", s(&default_container), "--password-file", s(&pw)]);
    assert!(
        dec.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(
        fs::read(&input).unwrap(),
        payload,
        "round trip must be exact"
    );

    // 3. The legacy `.omziff` suffix is still recognised and stripped.
    fs::remove_file(&input).unwrap();
    let legacy = dir.path().join("legacy.omziff");
    fs::copy(&default_container, &legacy).unwrap();
    let dec = run(&["decrypt", s(&legacy), "--password-file", s(&pw)]);
    assert!(
        dec.status.success(),
        "legacy-extension decrypt failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert!(
        dir.path().join("legacy").exists(),
        "a legacy `.omziff` suffix must still be stripped"
    );
    assert_eq!(fs::read(dir.path().join("legacy")).unwrap(), payload);

    // 4. A mixed-case suffix is handled the same way.
    let mixed = dir.path().join("Mixed.FFIMZO");
    fs::copy(&default_container, &mixed).unwrap();
    let dec = run(&["decrypt", s(&mixed), "--password-file", s(&pw)]);
    assert!(
        dec.status.success(),
        "mixed-case decrypt failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert!(
        dir.path().join("Mixed").exists(),
        "a mixed-case `.FFIMZO` suffix must be stripped"
    );
    assert_eq!(fs::read(dir.path().join("Mixed")).unwrap(), payload);
}

// --- WO40 / WO40-R: the manual PGP paste tool --------------------------------

/// The committed gpg 2.4.7 interop fixtures (test keys only).
const PGP_FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ffimzo-pgp/tests/fixtures");

/// `ffimzo pgp encrypt` -> `ffimzo pgp decrypt` round-trips byte-for-byte, and
/// the armor is a complete `PGP MESSAGE` block. Also proves the help states the
/// no-network scope.
#[test]
fn cli_pgp_encrypt_then_decrypt_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.txt");
    // CRLF and LF both, so the "preserve line endings" claim is exercised.
    fs::write(&plain, b"ffimzo pgp cli test\r\nsecond line, LF\n").unwrap();
    let msg = dir.path().join("msg.asc");
    let out = dir.path().join("out.txt");

    let enc = run(&[
        "pgp",
        "encrypt",
        "--to-key",
        &format!("{PGP_FIX}/recipient.pub.asc"),
        "--input",
        s(&plain),
        "--output",
        s(&msg),
    ]);
    assert!(
        enc.status.success(),
        "pgp encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
    let armor = fs::read_to_string(&msg).unwrap();
    assert!(armor.starts_with("-----BEGIN PGP MESSAGE-----"));
    assert!(armor.contains("-----END PGP MESSAGE-----"));
    assert!(armor.is_ascii(), "armor is ASCII");

    let dec = run(&[
        "pgp",
        "decrypt",
        "--key",
        &format!("{PGP_FIX}/recipient.sec.asc"),
        "--input",
        s(&msg),
        "--output",
        s(&out),
    ]);
    assert!(
        dec.status.success(),
        "pgp decrypt failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(
        fs::read(&out).unwrap(),
        fs::read(&plain).unwrap(),
        "the round trip must be byte-exact (line endings included)"
    );

    let help = run(&["pgp", "--help"]);
    let htext = String::from_utf8_lossy(&help.stdout);
    assert!(
        htext.contains("NO NETWORK CALL"),
        "the help must state the no-network scope: {htext}"
    );
}

/// A wrong secret key exits 2 (the CLI's authentication-failure status) and
/// writes no plaintext file.
#[test]
fn cli_pgp_wrong_key_exits_2_with_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.txt");
    fs::write(&plain, b"wrong-key case\n").unwrap();
    let msg = dir.path().join("msg.asc");
    let enc = run(&[
        "pgp",
        "encrypt",
        "--to-key",
        &format!("{PGP_FIX}/recipient.pub.asc"),
        "--input",
        s(&plain),
        "--output",
        s(&msg),
    ]);
    assert!(enc.status.success());

    let out = dir.path().join("should-not-exist.txt");
    let dec = run(&[
        "pgp",
        "decrypt",
        "--key",
        &format!("{PGP_FIX}/other.sec.asc"),
        "--input",
        s(&msg),
        "--output",
        s(&out),
    ]);
    assert_eq!(dec.status.code(), Some(2), "a wrong key is exit 2");
    assert!(!out.exists(), "no plaintext file may be produced");
    assert!(
        String::from_utf8_lossy(&dec.stderr).contains("not encrypted to the supplied secret key"),
        "the refusal must name the reason"
    );
}

/// A corrupted CRC24 footer is refused *before* any parsing, with exit 1 (it is
/// a copy error, not an authentication verdict), naming the checksum — and the
/// pristine block still decrypts.
#[test]
fn cli_pgp_corrupted_crc24_footer_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.txt");
    fs::write(&plain, b"crc24 case\n").unwrap();
    let msg = dir.path().join("msg.asc");
    let enc = run(&[
        "pgp",
        "encrypt",
        "--to-key",
        &format!("{PGP_FIX}/recipient.pub.asc"),
        "--input",
        s(&plain),
        "--output",
        s(&msg),
    ]);
    assert!(enc.status.success());

    // Pristine: decrypts.
    let ok = run(&[
        "pgp",
        "decrypt",
        "--key",
        &format!("{PGP_FIX}/recipient.sec.asc"),
        "--input",
        s(&msg),
    ]);
    assert!(ok.status.success());

    // Corrupt the last character of the CRC24 footer line.
    let bad_path = dir.path().join("bad.asc");
    let mut bytes = fs::read(&msg).unwrap();
    let footer = bytes
        .windows(1)
        .rposition(|w| w == b"=")
        .expect("a footer line");
    bytes[footer + 4] = if bytes[footer + 4] == b'A' {
        b'B'
    } else {
        b'A'
    };
    fs::write(&bad_path, &bytes).unwrap();

    let bad = run(&[
        "pgp",
        "decrypt",
        "--key",
        &format!("{PGP_FIX}/recipient.sec.asc"),
        "--input",
        s(&bad_path),
    ]);
    assert_eq!(bad.status.code(), Some(1), "a copy error is exit 1");
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("CRC24 footer"),
        "the refusal must name the checksum: {stderr}"
    );
}

/// A recipient whose algorithm this build does not offer is refused, exit 1, and
/// nothing is written.
#[test]
fn cli_pgp_refuses_an_unsupported_algorithm_recipient() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.txt");
    fs::write(&plain, b"brainpool case\n").unwrap();
    let out = dir.path().join("should-not-exist.asc");
    let enc = run(&[
        "pgp",
        "encrypt",
        "--to-key",
        &format!("{PGP_FIX}/unsupported-brainpool.pub.asc"),
        "--input",
        s(&plain),
        "--output",
        s(&out),
    ]);
    assert_eq!(enc.status.code(), Some(1));
    assert!(!out.exists(), "no armor may be written for a refused key");
    assert!(
        String::from_utf8_lossy(&enc.stderr).contains("brainpoolP256r1"),
        "the refusal must name the curve: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
}

/// The passphrase path: a protected key decrypts with `--passphrase-file`, and a
/// wrong passphrase exits 2.
#[test]
fn cli_pgp_passphrase_file_unlocks_the_protected_key() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.txt");
    fs::write(&plain, b"protected case\n").unwrap();
    let msg = dir.path().join("msg.asc");
    let enc = run(&[
        "pgp",
        "encrypt",
        "--to-key",
        &format!("{PGP_FIX}/protected.pub.asc"),
        "--input",
        s(&plain),
        "--output",
        s(&msg),
    ]);
    assert!(enc.status.success());

    let good = dir.path().join("good-pass.txt");
    fs::write(&good, "ffimzo-test-passphrase\n").unwrap();
    let ok = run(&[
        "pgp",
        "decrypt",
        "--key",
        &format!("{PGP_FIX}/protected.sec.asc"),
        "--passphrase-file",
        s(&good),
        "--input",
        s(&msg),
    ]);
    assert!(
        ok.status.success(),
        "the right passphrase must unlock the key: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(ok.stdout, fs::read(&plain).unwrap());

    let bad = dir.path().join("bad-pass.txt");
    fs::write(&bad, "not-the-passphrase\n").unwrap();
    let wrong = run(&[
        "pgp",
        "decrypt",
        "--key",
        &format!("{PGP_FIX}/protected.sec.asc"),
        "--passphrase-file",
        s(&bad),
        "--input",
        s(&msg),
    ]);
    assert_eq!(wrong.status.code(), Some(2), "a wrong passphrase is exit 2");
}
