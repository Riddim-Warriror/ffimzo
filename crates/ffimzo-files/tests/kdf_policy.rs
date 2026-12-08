//! Regression tests for the Phase 5 security review (`docs/security/05_phase5_review.md`).
//!
//! * **F1/F2** — an untrusted header chooses the Argon2id cost the *reader* pays,
//!   and it is paid before any tag can be checked. The fix bounds the reader, not
//!   the format, and adds the free size pre-check.
//! * **F4** — the same header can declare a `plaintext_len` that no file of this
//!   size could hold; that is now a verdict, not a wrap.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ffimzo_core::{CipherId, CostField, KdfCostLimits, KdfId};
use ffimzo_crypto::Argon2Params;
use ffimzo_files::{
    decrypt_file, decrypt_file_with, encrypt_bytes, DecryptOptions, EncryptOptions, FileError,
};

const PW: &[u8] = b"a strong passphrase";
const CHUNK: u32 = 1024;
const FAST: Argon2Params = Argon2Params::new(64, 1, 1);

/// Header offsets for the default AES-256-GCM layout (`H = 64`): see the offset
/// table in `docs/security/03_file_format_v1.md` §2.
const OFF_M_COST: usize = 10;
const OFF_T_COST: usize = 14;
const OFF_PLAINTEXT_LEN: usize = 56;

/// A refusal must be free. Deriving even one pass of the smallest legal Argon2id
/// configuration costs measurable time, and the hostile values used here would
/// cost tens of seconds to minutes, so a couple of seconds is a very generous
/// ceiling that only the *absence* of any derivation can meet.
const FREE: Duration = Duration::from_secs(2);

fn fast_opts() -> EncryptOptions {
    EncryptOptions {
        cipher: CipherId::Aes256Gcm,
        kdf: KdfId::Argon2id,
        kdf_params: FAST,
        chunk_size: CHUNK,
    }
}

/// Encrypt `payload` into `dir/name` and return its path.
fn container(dir: &Path, name: &str, payload: &[u8], opts: &EncryptOptions) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, encrypt_bytes(payload, PW, opts).unwrap()).unwrap();
    path
}

/// Overwrite a header field in a container on disk.
fn patch(path: &Path, offset: usize, bytes: &[u8]) {
    let mut data = fs::read(path).unwrap();
    data[offset..offset + bytes.len()].copy_from_slice(bytes);
    fs::write(path, data).unwrap();
}

/// F1: an enormous `t_cost` used to be a multi-hour, uninterruptible grind that
/// ended (if ever) in an authentication failure. It must now be refused before
/// any key is derived, and the refusal must name the field, value and limit.
#[test]
fn hostile_t_cost_is_refused_before_the_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let path = container(dir.path(), "hostile_t.ffimzo", &[7u8; 4000], &fast_opts());
    // 1_000_000 passes at 64 KiB would be ~140 s of derivation on this host.
    patch(&path, OFF_T_COST, &1_000_000u32.to_le_bytes());

    let out = dir.path().join("out.bin");
    let start = Instant::now();
    let err = decrypt_file(&path, &out, PW).unwrap_err();
    let elapsed = start.elapsed();

    match err {
        FileError::KdfCostPolicy(violation) => {
            assert_eq!(violation.field, CostField::Iterations);
            assert_eq!(violation.value, 1_000_000);
            assert_eq!(
                violation.limit,
                u64::from(KdfCostLimits::DEFAULT.max_t_cost)
            );
        }
        other => panic!("expected a KDF cost policy refusal, got {other:?}"),
    }
    assert!(!out.exists(), "a refused container must produce no output");
    assert!(
        elapsed < FREE,
        "the refusal must cost nothing, took {elapsed:?}"
    );
}

/// F2: an enormous `m_cost` asks the defender for up to 4 TiB. It must be refused
/// by the policy, without even attempting the allocation.
#[test]
fn hostile_m_cost_is_refused_before_any_allocation() {
    let dir = tempfile::tempdir().unwrap();
    let path = container(dir.path(), "hostile_m.ffimzo", &[7u8; 4000], &fast_opts());
    patch(&path, OFF_M_COST, &u32::MAX.to_le_bytes());

    let out = dir.path().join("out.bin");
    let start = Instant::now();
    let err = decrypt_file(&path, &out, PW).unwrap_err();
    let elapsed = start.elapsed();

    match err {
        FileError::KdfCostPolicy(violation) => {
            assert_eq!(violation.field, CostField::Memory);
            assert_eq!(violation.value, u64::from(u32::MAX));
            assert_eq!(
                violation.limit,
                u64::from(KdfCostLimits::DEFAULT.max_m_cost)
            );
        }
        other => panic!("expected a KDF cost policy refusal, got {other:?}"),
    }
    assert!(!out.exists());
    assert!(elapsed < FREE, "took {elapsed:?}");
}

/// The opt-out must actually opt out: a *moderately* over-policy file, decrypted
/// with the ceiling lifted, reaches the KDF and fails for the real reason
/// (authentication), while the same file is refused by policy without it.
#[test]
fn allow_kdf_cost_lifts_the_ceiling_for_a_trusted_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = container(dir.path(), "over.ffimzo", &[3u8; 2000], &fast_opts());
    // 100 passes is above the default ceiling of 64 and cheap (~14 ms) to derive.
    patch(&path, OFF_T_COST, &100u32.to_le_bytes());
    let out = dir.path().join("out.bin");

    let refused = decrypt_file(&path, &out, PW).unwrap_err();
    assert!(
        matches!(refused, FileError::KdfCostPolicy(_)),
        "default policy must refuse a 100-pass header, got {refused:?}"
    );

    let relaxed = DecryptOptions {
        kdf_limits: KdfCostLimits::UNLIMITED,
        ..DecryptOptions::default()
    };
    let err = decrypt_file_with(&path, &out, PW, &relaxed).unwrap_err();
    assert!(
        matches!(err, FileError::Authentication),
        "with the ceiling lifted the file must reach the KDF and fail authentication, got {err:?}"
    );
    assert!(!out.exists());
}

/// The policy must accept the tool's own defaults (64 MiB / 3 passes / 4 lanes)
/// with no flag at all — and a real round trip through them must still work.
///
/// Gated behind `#[ignore]` because deriving with the production cost takes ~18 s
/// in an unoptimized test build (~0.5 s in release). Run it explicitly with:
///
/// ```text
/// cargo test -p ffimzo-files --test kdf_policy -- --ignored tool_default_parameters
/// ```
#[test]
#[ignore = "slow: derives with the production Argon2id cost; run with --ignored"]
fn tool_default_parameters_are_accepted_and_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let defaults = EncryptOptions {
        kdf_params: Argon2Params::DEFAULT,
        ..fast_opts()
    };
    let payload = vec![0x5Au8; 2048];
    let path = container(dir.path(), "defaults.ffimzo", &payload, &defaults);

    let out = dir.path().join("out.bin");
    let header = decrypt_file(&path, &out, PW).expect("the tool's own defaults must be accepted");
    assert_eq!(header.m_cost, Argon2Params::DEFAULT_M_COST);
    assert_eq!(header.t_cost, Argon2Params::DEFAULT_T_COST);
    assert_eq!(header.p_cost, Argon2Params::DEFAULT_P_COST);
    assert_eq!(fs::read(&out).unwrap(), payload);
}

/// F1's cheap half: a header that declares more plaintext than the file could
/// possibly hold is refused from public data alone, before the KDF.
#[test]
fn plaintext_len_that_cannot_fit_is_refused_before_the_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let path = container(dir.path(), "huge.ffimzo", &[9u8; 4000], &fast_opts());
    patch(&path, OFF_PLAINTEXT_LEN, &u64::MAX.to_le_bytes());

    let out = dir.path().join("out.bin");
    let start = Instant::now();
    let err = decrypt_file(&path, &out, PW).unwrap_err();
    let elapsed = start.elapsed();

    match err {
        FileError::PlaintextTooLarge {
            declared,
            file_size,
        } => {
            assert_eq!(declared, u64::MAX);
            assert_eq!(file_size, fs::metadata(&path).unwrap().len());
        }
        other => panic!("expected a plaintext-fits refusal, got {other:?}"),
    }
    assert!(!out.exists());
    assert!(elapsed < FREE, "took {elapsed:?}");
}

/// A plaintext length that is only *just* too long for the file is caught the
/// same way (this is the "cannot fit in this file" verdict, not an overflow).
#[test]
fn plaintext_len_just_above_the_file_size_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = container(dir.path(), "slight.ffimzo", &[9u8; 4000], &fast_opts());
    let size = fs::metadata(&path).unwrap().len();
    patch(&path, OFF_PLAINTEXT_LEN, &size.to_le_bytes());

    let out = dir.path().join("out.bin");
    assert!(matches!(
        decrypt_file(&path, &out, PW).unwrap_err(),
        FileError::PlaintextTooLarge { .. }
    ));
    assert!(!out.exists());
}

/// Any other disagreement between the header's implied size and the real file
/// size (here: a single truncated byte) is also refused before the KDF, so the
/// defender does not pay for a file that cannot be what it claims.
#[test]
fn size_mismatch_is_refused_before_the_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let path = container(dir.path(), "truncated.ffimzo", &[9u8; 4000], &fast_opts());
    let mut data = fs::read(&path).unwrap();
    data.pop();
    fs::write(&path, &data).unwrap();

    let out = dir.path().join("out.bin");
    let err = decrypt_file(&path, &out, PW).unwrap_err();
    assert!(
        matches!(err, FileError::SizeMismatch { actual, .. } if actual == data.len() as u64),
        "got {err:?}"
    );
    assert!(!out.exists());
}

/// The **disk axis** of the same resource defect as F1/F2 (review follow-up §7
/// item 1): a hostile container of size *N* used to make the reader write ≈*N*
/// bytes of plaintext to the destination before the final tag could reject it.
/// The number of plaintext bytes a container makes the reader write is exactly its
/// declared `plaintext_len`, so a container that cannot fit in the destination's
/// free space is now refused before any KDF work and before a byte is written —
/// including through the *stream* API, where the container-size pre-checks cannot
/// run at all.
///
/// `procfs` reports zero free space, which makes the test independent of this
/// host's disk usage.
#[cfg(target_os = "linux")]
#[test]
fn declared_output_beyond_the_destination_free_space_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = container(dir.path(), "small.ffimzo", &[9u8; 4000], &fast_opts());
    let container_bytes = fs::read(&path).unwrap();
    let dest = Path::new("/proc/self/ffimzo-lib-test.out");

    // File API.
    let start = Instant::now();
    let err = decrypt_file(&path, dest, PW).unwrap_err();
    assert!(
        matches!(err, FileError::OutputAboveFreeSpace { .. }),
        "got {err:?}"
    );
    assert!(start.elapsed() < FREE, "the refusal must be free");

    // Stream API: no length is known for the input, so this is the only bound left.
    let mut src = &container_bytes[..];
    let err = ffimzo_files::decrypt_reader_to_path(&mut src, dest, PW).unwrap_err();
    assert!(
        matches!(err, FileError::OutputAboveFreeSpace { .. }),
        "got {err:?}"
    );
    assert!(!dest.exists(), "nothing may be created in the destination");

    // The opt-out restores the previous behaviour: the policy no longer refuses
    // (the destination's own write error is then the failure).
    let relaxed = DecryptOptions {
        enforce_free_space: false,
        ..DecryptOptions::default()
    };
    let err = decrypt_file_with(&path, dest, PW, &relaxed).unwrap_err();
    assert!(
        !matches!(err, FileError::OutputAboveFreeSpace { .. }),
        "the opt-out must remove the policy refusal, got {err:?}"
    );
}
