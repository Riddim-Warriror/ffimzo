//! Round-trip and property tests for the container format.
//!
//! Fast Argon2id parameters are used throughout (m=64 KiB, t=1, p=1) so the
//! suite runs quickly on the development host; the *format* is identical to
//! production, only the KDF cost differs.

use std::collections::HashSet;
use std::fs;

use ffimzo_core::{CipherId, KdfId};
use ffimzo_crypto::aead::nonce_for_counter;
use ffimzo_crypto::Argon2Params;
use ffimzo_files::{decrypt_bytes, encrypt_bytes, read_header, EncryptOptions};

const PW: &[u8] = b"correct horse battery staple";
const CHUNK: u32 = 1024;
/// Test-speed Argon2id parameters.
const FAST: Argon2Params = Argon2Params::new(64, 1, 1);

const CIPHERS: [CipherId; 2] = [CipherId::Aes256Gcm, CipherId::XChaCha20Poly1305];

fn opts(cipher: CipherId, chunk_size: u32) -> EncryptOptions {
    EncryptOptions {
        cipher,
        kdf: KdfId::Argon2id,
        kdf_params: FAST,
        chunk_size,
    }
}

fn binary(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 31 + 7) % 256).expect("mod 256 fits in u8"))
        .collect()
}

fn text(len: usize) -> Vec<u8> {
    let unit = "ffimzo round-trip: the quick brown fox — 0123456789 …\n";
    unit.as_bytes().iter().copied().cycle().take(len).collect()
}

fn roundtrip(cipher: CipherId, data: &[u8]) {
    let container = encrypt_bytes(data, PW, &opts(cipher, CHUNK)).expect("encrypt");
    let recovered = decrypt_bytes(&container, PW).expect("decrypt");
    assert_eq!(recovered, data, "cipher {cipher} len {}", data.len());
}

/// Sizes that specifically exercise the chunking boundaries.
fn edge_sizes() -> Vec<usize> {
    let c = CHUNK as usize;
    vec![0, 1, 2, 1023, c, c + 1, 3 * c + 500]
}

#[test]
fn roundtrip_binary_all_edge_sizes_both_ciphers() {
    for cipher in CIPHERS {
        for len in edge_sizes() {
            roundtrip(cipher, &binary(len));
        }
    }
}

#[test]
fn roundtrip_text_all_edge_sizes_both_ciphers() {
    for cipher in CIPHERS {
        for len in edge_sizes() {
            roundtrip(cipher, &text(len));
        }
    }
}

#[test]
fn empty_input_produces_header_plus_final_tag_only() {
    let container = encrypt_bytes(b"", PW, &opts(CipherId::Aes256Gcm, CHUNK)).unwrap();
    let (header, header_bytes) = read_header(&mut &container[..]).unwrap();
    assert_eq!(header.plaintext_len, 0);
    assert_eq!(header.chunk_count(), 0);
    // header + exactly one 16-byte final tag, no data chunks.
    assert_eq!(container.len(), header_bytes.len() + 16);
    assert_eq!(decrypt_bytes(&container, PW).unwrap(), Vec::<u8>::new());
}

#[test]
fn nonce_and_salt_unique_across_many_encryptions() {
    // This is the property whose violation (nonce reuse) is catastrophic.
    let data = binary(3000); // several chunks
    let mut bases: HashSet<Vec<u8>> = HashSet::new();
    let mut salts: HashSet<[u8; 16]> = HashSet::new();
    let mut chunk_nonces: HashSet<Vec<u8>> = HashSet::new();

    for _ in 0..128 {
        let container = encrypt_bytes(&data, PW, &opts(CipherId::Aes256Gcm, CHUNK)).unwrap();
        let (header, _) = read_header(&mut &container[..]).unwrap();
        assert!(bases.insert(header.base_nonce.clone()), "base nonce reused");
        assert!(salts.insert(header.salt), "salt reused");
        for i in 0..header.chunk_count() {
            assert!(
                chunk_nonces.insert(nonce_for_counter(&header.base_nonce, i)),
                "chunk nonce reused"
            );
        }
    }
    assert_eq!(bases.len(), 128);
    assert_eq!(salts.len(), 128);
}

#[test]
fn unicode_and_unusual_filenames_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let names = [
        "文件 — ünïcødé 💾 (test).txt",
        "spaces and 'quotes' & $pecials.dat",
        "  leading and trailing  ",
    ];
    let data = text(2500);
    for name in names {
        let input = dir.path().join(name);
        fs::write(&input, &data).unwrap();

        let container = dir.path().join(format!("{name}.ffimzo"));
        ffimzo_files::encrypt_file(&input, &container, PW, &opts(CipherId::Aes256Gcm, CHUNK))
            .unwrap_or_else(|e| panic!("encrypt {name}: {e}"));

        let output = dir.path().join(format!("{name}.back"));
        ffimzo_files::decrypt_file(&container, &output, PW)
            .unwrap_or_else(|e| panic!("decrypt {name}: {e}"));
        assert_eq!(fs::read(&output).unwrap(), data, "name {name}");
    }
}

#[test]
fn info_reports_consistent_size() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("payload.bin");
    fs::write(&input, binary(5000)).unwrap();
    let container = dir.path().join("payload.bin.ffimzo");
    ffimzo_files::encrypt_file(
        &input,
        &container,
        PW,
        &opts(CipherId::XChaCha20Poly1305, CHUNK),
    )
    .unwrap();

    let info = ffimzo_files::info(&container).unwrap();
    assert_eq!(info.header.plaintext_len, 5000);
    assert_eq!(info.header.cipher, CipherId::XChaCha20Poly1305);
    assert!(info.size_consistent(), "expected consistent container size");
}

/// Large-file test, gated behind `#[ignore]` so the default suite stays fast.
///
/// Run explicitly with:
///
/// ```text
/// cargo test -p ffimzo-files --test roundtrip -- --ignored --nocapture large_file
/// ```
///
/// It streams an 8 MiB payload through a real file (128 chunks at the 64 KiB
/// default) to exercise multi-chunk streaming without holding it all in memory
/// twice.
#[test]
#[ignore = "large: run with --ignored"]
fn large_file_roundtrip_8mib() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("large.bin");
    let total = 8 * 1024 * 1024;

    // Deterministic, cheap-to-generate 8 MiB payload written in 64 KiB blocks.
    let block: Vec<u8> = (0..65536u32)
        .map(|i| u8::try_from(i % 251).expect("mod 251 fits in u8"))
        .collect();
    let mut f = fs::File::create(&input).unwrap();
    for _ in 0..(total / block.len()) {
        f.write_all(&block).unwrap();
    }
    f.sync_all().unwrap();
    drop(f);

    let container = dir.path().join("large.bin.ffimzo");
    let header = ffimzo_files::encrypt_file(
        &input,
        &container,
        PW,
        &EncryptOptions {
            cipher: CipherId::Aes256Gcm,
            kdf: KdfId::Argon2id,
            kdf_params: FAST,
            chunk_size: 64 * 1024,
        },
    )
    .unwrap();
    assert_eq!(header.plaintext_len, total as u64);
    assert_eq!(header.chunk_count(), 128);

    let output = dir.path().join("large.out");
    let dh = ffimzo_files::decrypt_file(&container, &output, PW).unwrap();
    assert_eq!(dh.plaintext_len, total as u64);
    assert_eq!(fs::metadata(&output).unwrap().len(), total as u64);

    // Compare by hashing rather than loading 8 MiB twice.
    assert_eq!(
        ffimzo_files::hash_file(&input, ffimzo_files::HashAlgorithm::Blake3).unwrap(),
        ffimzo_files::hash_file(&output, ffimzo_files::HashAlgorithm::Blake3).unwrap()
    );
}
