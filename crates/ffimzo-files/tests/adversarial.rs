//! Bounded stable-toolchain properties. These are regression tests, not a proof
//! over all inputs. See docs/security/08_fuzzing_approach.md for scope and limits.
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use ffimzo_core::{
    CipherId, ContainerHeader, KdfId, FORMAT_VERSION, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, SALT_LEN,
};
use ffimzo_crypto::Argon2Params;
use ffimzo_files::{
    decrypt_bytes, decrypt_file_with, decrypt_reader_to_path_with, decrypt_reader_to_writer,
    encrypt_bytes, read_header, DecryptOptions, EncryptOptions, FileError, TempMode,
};
use quickcheck::{Gen, QuickCheck};

const PW: &[u8] = b"disposable adversarial test passphrase";
const CIPHERS: [CipherId; 2] = [CipherId::Aes256Gcm, CipherId::XChaCha20Poly1305];
const CHUNK: usize = 1024;

fn options(cipher: CipherId) -> EncryptOptions {
    EncryptOptions {
        cipher,
        kdf: KdfId::Argon2id,
        kdf_params: Argon2Params::new(8, 1, 1),
        chunk_size: CHUNK as u32,
    }
}

fn header(cipher: CipherId) -> ContainerHeader {
    ContainerHeader {
        format_version: FORMAT_VERSION,
        cipher,
        kdf: KdfId::Argon2id,
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
        salt: [0x51; SALT_LEN],
        base_nonce: vec![0x27; cipher.nonce_len()],
        chunk_size: CHUNK as u32,
        plaintext_len: 0,
    }
}

fn check_header(bytes: &[u8]) {
    if let Ok((h, consumed)) = ContainerHeader::parse(bytes) {
        assert_eq!(h.format_version, FORMAT_VERSION);
        assert_eq!(h.kdf, KdfId::Argon2id);
        assert_eq!(h.salt.len(), usize::from(bytes[22]));
        assert_eq!(h.salt, bytes[23..39]);
        assert_eq!(h.base_nonce.len(), h.cipher.nonce_len());
        assert_eq!(h.base_nonce.len(), usize::from(bytes[39]));
        assert!((MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&h.chunk_size));
        assert_ne!(h.p_cost, 0);
        assert_ne!(h.t_cost, 0);
        assert!(h.m_cost >= h.p_cost.saturating_mul(8));
        for (offset, value) in [(10, h.m_cost), (14, h.t_cost), (18, h.p_cost)] {
            assert_eq!(
                value,
                u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
            );
        }
        assert_eq!(consumed, 52 + h.cipher.nonce_len());
        assert!(consumed <= bytes.len());
        assert_eq!(h.serialize(), bytes[..consumed]);
        // F4: compare with a genuinely wider, independent size calculation.
        let count = u128::from(h.plaintext_len).div_ceil(u128::from(h.chunk_size));
        let size = consumed as u128 + u128::from(h.plaintext_len) + 16 * count + 16;
        assert_eq!(h.chunk_count() as u128, count);
        assert_eq!(h.expected_container_size(), u64::try_from(size).ok());
        assert_eq!(
            h.expected_container_size_saturating(),
            size.min(u128::from(u64::MAX)) as u64
        );
        let (stream_header, raw) = read_header(&mut &bytes[..]).unwrap();
        assert_eq!(stream_header, h);
        assert_eq!(raw, bytes[..consumed]);
    }
}

#[test]
fn arbitrary_header_bytes_do_not_panic() {
    fn property(bytes: Vec<u8>) -> bool {
        check_header(&bytes);
        // Also bypass the magic guard: random-only data almost never does so.
        let mut prefixed = b"OMZIFF".to_vec();
        prefixed.extend_from_slice(&bytes);
        check_header(&prefixed);
        true
    }
    QuickCheck::new()
        .tests(512)
        .gen(Gen::new(4096))
        .quickcheck(property as fn(Vec<u8>) -> bool);
}

#[test]
fn structured_headers_preserve_invariants_and_size_arithmetic() {
    fn property(m: u32, t: u32, p: u32, chunk: u32, len: u64, bytes: Vec<u8>) -> bool {
        for cipher in CIPHERS {
            let mut h = header(cipher);
            h.plaintext_len = len;
            // Always exercise successful parsing, including extreme u64 lengths.
            check_header(&h.serialize());
            h.m_cost = m;
            h.t_cost = t;
            h.p_cost = p;
            h.chunk_size = chunk;
            let mut wire = h.serialize();
            wire.extend_from_slice(&bytes);
            check_header(&wire);
            // Random mutations in every header region, not only bad magic.
            for (i, b) in bytes.iter().take(h.header_len()).enumerate() {
                wire[i] ^= b;
                check_header(&wire);
                wire[i] ^= b;
            }
        }
        true
    }
    QuickCheck::new()
        .tests(256)
        .gen(Gen::new(128))
        .quickcheck(property as fn(u32, u32, u32, u32, u64, Vec<u8>) -> bool);
    for cipher in CIPHERS {
        for len in [0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
            for chunk in [MIN_CHUNK_SIZE, MAX_CHUNK_SIZE] {
                let mut h = header(cipher);
                h.plaintext_len = len;
                h.chunk_size = chunk;
                check_header(&h.serialize());
            }
        }
    }
}

// Include directories and bytes, not merely !out.exists(). The sibling canary
// checks the namespace outside the destination (but within our disposable tree).
fn snapshot(root: &Path) -> BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, at: &Path, out: &mut BTreeMap<std::path::PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.insert(path.strip_prefix(root).unwrap().to_owned(), None);
                walk(root, &path, out);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    Some(fs::read(path).unwrap()),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

struct Sandbox {
    root: tempfile::TempDir,
}

/// A reader that hands out `fail_at` bytes and then returns a genuine I/O error
/// (not EOF), so the fault path differs from plain truncation.
struct FaultyReader {
    data: Vec<u8>,
    pos: usize,
    fail_at: usize,
}

impl std::io::Read for FaultyReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.fail_at {
            return Err(std::io::Error::other("injected adversarial read failure"));
        }
        let n = buf
            .len()
            .min(self.fail_at - self.pos)
            .min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Sandbox {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("dest")).unwrap();
        fs::write(root.path().join("outside-canary"), b"outside untouched").unwrap();
        fs::write(root.path().join("dest/canary"), b"inside untouched").unwrap();
        Self { root }
    }

    fn rejects(&self, bytes: &[u8], opts: &DecryptOptions) {
        let input = self.root.path().join("input.ffimzo");
        let output = self.root.path().join("dest/output");
        fs::write(&input, bytes).unwrap();
        let before = snapshot(self.root.path());
        let err = decrypt_file_with(&input, &output, PW, opts).unwrap_err();
        assert_eq!(snapshot(self.root.path()), before, "file error: {err:?}");
        let err = decrypt_reader_to_path_with(&mut &bytes[..], &output, PW, opts).unwrap_err();
        assert_eq!(snapshot(self.root.path()), before, "stream error: {err:?}");
    }
}

#[test]
fn arbitrary_unauthenticated_bytes_leave_destination_unchanged() {
    fn property(bytes: Vec<u8>) -> bool {
        let sandbox = Sandbox::new();
        for mode in [TempMode::Auto, TempMode::Named] {
            let opts = DecryptOptions {
                temp_mode: mode,
                ..DecryptOptions::default()
            };
            sandbox.rejects(&bytes, &opts);
            // Structured but unauthenticated corpus reaches KDF/chunk/final-tag
            // handling. Never use arbitrary KDF costs in this fast in-process test.
            for cipher in CIPHERS {
                let mut h = header(cipher);
                h.plaintext_len = bytes.len() as u64;
                let mut shaped = h.serialize();
                shaped.extend_from_slice(&bytes);
                shaped.resize(h.expected_container_size().unwrap() as usize, 0);
                sandbox.rejects(&shaped, &opts);
            }
        }
        true
    }
    QuickCheck::new()
        .tests(64)
        .gen(Gen::new(4096))
        .quickcheck(property as fn(Vec<u8>) -> bool);
}

#[test]
fn arbitrary_plaintext_roundtrips_both_ciphers_and_chunk_boundaries() {
    fn property(seed: Vec<u8>, length: u16) -> bool {
        for len in [
            0,
            1,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            3 * CHUNK + 17,
            usize::from(length) % 8193,
            seed.len(),
        ] {
            let data: Vec<u8> = (0..len)
                .map(|i| seed.get(i % seed.len().max(1)).copied().unwrap_or(0))
                .collect();
            for cipher in CIPHERS {
                let container = encrypt_bytes(&data, PW, &options(cipher)).unwrap();
                assert_eq!(decrypt_bytes(&container, PW).unwrap(), data);
                let sandbox = Sandbox::new();
                let out = sandbox.root.path().join("dest/output");
                decrypt_reader_to_path_with(
                    &mut &container[..],
                    &out,
                    PW,
                    &DecryptOptions::default(),
                )
                .unwrap();
                assert_eq!(fs::read(out).unwrap(), data);
                assert_eq!(
                    fs::read(sandbox.root.path().join("outside-canary")).unwrap(),
                    b"outside untouched"
                );
            }
        }
        true
    }
    QuickCheck::new()
        .tests(12)
        .gen(Gen::new(8193))
        .quickcheck(property as fn(Vec<u8>, u16) -> bool);
}

#[test]
fn every_small_truncation_and_sampled_multichunk_truncations_leave_no_output() {
    fn property(data: Vec<u8>) -> bool {
        let sandbox = Sandbox::new();
        for cipher in CIPHERS {
            let small = encrypt_bytes(&data[..data.len().min(8)], PW, &options(cipher)).unwrap();
            let large_data: Vec<u8> = (0..3 * CHUNK + 1)
                .map(|i| data.get(i % data.len().max(1)).copied().unwrap_or(0))
                .collect();
            let large = encrypt_bytes(&large_data, PW, &options(cipher)).unwrap();
            for mode in [TempMode::Auto, TempMode::Named] {
                let opts = DecryptOptions {
                    temp_mode: mode,
                    ..DecryptOptions::default()
                };
                for offset in 0..small.len() {
                    sandbox.rejects(&small[..offset], &opts);
                }
                let h = ContainerHeader::parse(&large).unwrap().1;
                let mut offsets = vec![
                    0,
                    h - 1,
                    h,
                    large.len() - 17,
                    large.len() - 16,
                    large.len() - 1,
                ];
                for boundary in (h..large.len()).step_by(CHUNK + 16) {
                    offsets.extend([
                        boundary.saturating_sub(1),
                        boundary,
                        (boundary + 1).min(large.len() - 1),
                    ]);
                }
                offsets.sort_unstable();
                offsets.dedup();
                for offset in offsets {
                    sandbox.rejects(&large[..offset], &opts);
                }
            }
        }
        true
    }
    QuickCheck::new()
        .tests(2)
        .gen(Gen::new(32))
        .quickcheck(property as fn(Vec<u8>) -> bool);
}

#[test]
fn legacy_boundary_is_only_a_nonpanicking_stub() {
    fn property(input: Vec<u8>, passphrase: Vec<u8>) -> bool {
        assert!(!ffimzo_legacy::legacy_read_supported());
        assert_eq!(
            ffimzo_legacy::decrypt_legacy(&input, &passphrase),
            Err(ffimzo_legacy::LegacyError::NotImplemented)
        );
        true
    }
    QuickCheck::new()
        .tests(256)
        .gen(Gen::new(4096))
        .quickcheck(property as fn(Vec<u8>, Vec<u8>) -> bool);
}

/// Task 3: a hostile *parsed* header (the format accepts it; the reader policy
/// refuses it) must be refused before the KDF. Measured as a ratio to a bare
/// `info`-class parse on the same host, so this is a regression test for
/// "roughly the cost of a parse", not a claim that the KDF categorically never
/// runs. Allocation cannot be bounded in-process; RLIMIT_AS in the CLI sweep is
/// the actual allocation bound (32 MiB here vs. an m_cost that would need GiB).
#[test]
fn parsed_cost_refusal_costs_the_same_order_as_a_header_parse() {
    let mut hostile = header(CipherId::Aes256Gcm);
    hostile.m_cost = u32::MAX; // 4 TiB: the policy refuses it before any allocation

    // Calibrate: how long a parse alone takes on this host, best of 1000.
    let mut parse = AltBest(Duration::from_secs(1));
    for _ in 0..1000 {
        let start = Instant::now();
        let _ = ContainerHeader::parse(&hostile.serialize()).unwrap();
        parse.record(start.elapsed());
    }

    // Decrypt refuses: the error is the policy violation, not an allocation.
    let mut best = AltBest(Duration::from_secs(1));
    for _ in 0..200 {
        let start = Instant::now();
        let err = decrypt_reader_to_writer(&mut &hostile.serialize()[..], &mut Vec::new(), PW)
            .unwrap_err();
        best.record(start.elapsed());
        assert!(matches!(err, FileError::KdfCostPolicy(_)), "got {err:?}");
    }
    // Generous: a real derive at m_cost 8/t=1 costs ~ms; a 4 TiB allocation or
    // a u32::MAX-pass derive would cost seconds to minutes.
    let ceiling = parse.best().max(Duration::from_millis(2)) * 50;
    assert!(
        best.best() < ceiling,
        "a parsed-cost refusal took {:?}, more than {:?} (50x the {:?} parse best)",
        best.best(),
        ceiling,
        parse.best()
    );
}

/// Small helper: the smallest duration observed, so a single scheduling blip
/// cannot fail the ratio test.
struct AltBest(Duration);

impl AltBest {
    fn record(&mut self, value: Duration) {
        self.0 = self.0.min(value);
    }
    fn best(&self) -> Duration {
        self.0
    }
}

/// Task 1: the `Read` boundary the pure-byte properties cannot reach. A genuine
/// mid-stream I/O fault at every (sampled) position must fail closed and publish
/// nothing — a different code path from truncation's short read.
#[test]
fn reader_io_faults_at_sampled_positions_leave_no_output() {
    for cipher in CIPHERS {
        let container = encrypt_bytes(&vec![0x77; 2 * CHUNK + 3], PW, &options(cipher)).unwrap();
        // `fail_at == container.len()` is excluded deliberately: there the fault
        // only fires at the trailing end-of-stream probe, where an I/O error and
        // EOF are both accepted as "no trailing data" (container.rs). Every
        // earlier position deprives the reader of bytes it still needs.
        for fail_at in (0..container.len()).step_by(7) {
            let sandbox = Sandbox::new();
            let out = sandbox.root.path().join("dest/output");
            let before = snapshot(sandbox.root.path());
            let mut reader = FaultyReader {
                data: container.clone(),
                pos: 0,
                fail_at,
            };
            let result =
                decrypt_reader_to_path_with(&mut reader, &out, PW, &DecryptOptions::default());
            assert!(result.is_err(), "an I/O fault at {fail_at} must fail");
            assert_eq!(
                snapshot(sandbox.root.path()),
                before,
                "an I/O fault at {fail_at} must leave the destination unchanged"
            );
        }
    }
}

#[test]
fn final_tag_failure_does_not_publish_but_raw_writer_exposes_plaintext() {
    // Pin the real limitation instead of claiming that final-tag rejection
    // means no plaintext was ever written. The path API cleans up the temp.
    for cipher in CIPHERS {
        let plaintext = vec![0x42; 3 * CHUNK];
        let mut container = encrypt_bytes(&plaintext, PW, &options(cipher)).unwrap();
        *container.last_mut().unwrap() ^= 1;
        let mut writer = Vec::new();
        assert!(matches!(
            decrypt_reader_to_writer(&mut &container[..], &mut writer, PW),
            Err(FileError::Authentication)
        ));
        assert_eq!(writer, plaintext);
        for mode in [TempMode::Auto, TempMode::Named] {
            Sandbox::new().rejects(
                &container,
                &DecryptOptions {
                    temp_mode: mode,
                    ..DecryptOptions::default()
                },
            );
        }
    }
}
