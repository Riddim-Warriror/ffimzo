//! Negative and robustness tests: every tampering / truncation / interruption
//! path must fail closed and leave no usable output.

use std::io::{self, Read};
use std::path::Path;

use ffimzo_core::{CipherId, FormatError, KdfId};
use ffimzo_crypto::Argon2Params;
use ffimzo_files::{decrypt_bytes, encrypt_bytes, read_header, EncryptOptions, FileError};

const PW: &[u8] = b"a strong passphrase";
const CHUNK: u32 = 1024;
const FAST: Argon2Params = Argon2Params::new(64, 1, 1);

const CIPHERS: [CipherId; 2] = [CipherId::Aes256Gcm, CipherId::XChaCha20Poly1305];

fn opts(cipher: CipherId) -> EncryptOptions {
    EncryptOptions {
        cipher,
        kdf: KdfId::Argon2id,
        kdf_params: FAST,
        chunk_size: CHUNK,
    }
}

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 256).expect("fits"))
        .collect()
}

fn header_len(container: &[u8]) -> usize {
    read_header(&mut &container[..]).unwrap().1.len()
}

fn assert_authentication(err: FileError) {
    assert!(
        matches!(err, FileError::Authentication),
        "expected Authentication, got {err:?}"
    );
}

#[test]
fn wrong_password_fails_cleanly() {
    for cipher in CIPHERS {
        for len in [0usize, 1, 3000] {
            let container = encrypt_bytes(&payload(len), PW, &opts(cipher)).unwrap();
            let err = decrypt_bytes(&container, b"the wrong password").unwrap_err();
            assert_authentication(err);
        }
    }
}

#[test]
fn flipped_ciphertext_byte_fails() {
    for cipher in CIPHERS {
        let mut container = encrypt_bytes(&payload(3000), PW, &opts(cipher)).unwrap();
        let hl = header_len(&container);
        container[hl] ^= 0x01; // first ciphertext byte
        assert_authentication(decrypt_bytes(&container, PW).unwrap_err());

        // A later chunk as well.
        let mut container = encrypt_bytes(&payload(3000), PW, &opts(cipher)).unwrap();
        let hl = header_len(&container);
        container[hl + CHUNK as usize + 16 + 5] ^= 0x80;
        assert_authentication(decrypt_bytes(&container, PW).unwrap_err());
    }
}

#[test]
fn flipped_tag_byte_fails() {
    // Corrupt the whole-file final tag: last byte of the container.
    let mut container = encrypt_bytes(&payload(3000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    let last = container.len() - 1;
    container[last] ^= 0x01;
    assert_authentication(decrypt_bytes(&container, PW).unwrap_err());
}

#[test]
fn truncated_container_fails() {
    let container = encrypt_bytes(&payload(3000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    let hl = header_len(&container);

    // Drop the final tag entirely.
    let err = decrypt_bytes(&container[..container.len() - 1], PW).unwrap_err();
    assert!(matches!(err, FileError::Truncated), "got {err:?}");

    // Cut in the middle of the first chunk's ciphertext.
    let err = decrypt_bytes(&container[..hl + 100], PW).unwrap_err();
    assert!(matches!(err, FileError::Truncated), "got {err:?}");

    // Cut inside the header.
    let err = decrypt_bytes(&container[..20], PW).unwrap_err();
    assert!(matches!(err, FileError::Truncated), "got {err:?}");
}

#[test]
fn swapped_chunks_fail() {
    // 3000 bytes / 1024 => chunks of 1024, 1024, 952; ciphertext blocks +16 tag.
    let mut container = encrypt_bytes(&payload(3000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    let hl = header_len(&container);
    let block = CHUNK as usize + 16;

    let block0 = container[hl..hl + block].to_vec();
    let block1 = container[hl + block..hl + 2 * block].to_vec();
    container[hl..hl + block].copy_from_slice(&block1);
    container[hl + block..hl + 2 * block].copy_from_slice(&block0);

    assert_authentication(decrypt_bytes(&container, PW).unwrap_err());
}

#[test]
fn tampered_header_algorithm_id_fails() {
    let mut container = encrypt_bytes(&payload(1000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    container[8] = 9; // unknown cipher id
    assert!(matches!(
        decrypt_bytes(&container, PW).unwrap_err(),
        FileError::Format(FormatError::UnknownCipher(9))
    ));
}

#[test]
fn tampered_header_kdf_params_fail() {
    // Header offset table (all little-endian) — pick a tamper offset from here,
    // never a magic byte number, or you will corrupt a multi-byte cost field:
    //
    //   0..6   magic "OMZIFF"        22     salt_len
    //   6..8   format_version u16    23..39 salt
    //   8      cipher_id             39     nonce_len
    //   9      kdf_id                40..   base_nonce
    //   10..14 argon2 m_cost u32     52..   chunk_size (12-byte nonce) / 64.. (24-byte)
    //   14..18 argon2 t_cost u32     56..   plaintext_len u64
    //   18..22 argon2 p_cost u32
    //
    // byte 16 was the original choice and is WRONG: it is the *second* byte of
    // t_cost, producing t_cost = 0x00050001 = 327681 Argon2id passes (a KDF
    // runaway, not a hang). Use offset 14 — the low byte of t_cost — and pick a
    // value that keeps the parameters in-range so the parse step still succeeds
    // and the tamper is caught by authentication, which is what this test is for.
    let mut container = encrypt_bytes(&payload(1000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    let original_byte = container[14];
    // FAST uses t_cost = 1; 5 is a different, still-valid iteration count.
    container[14] = 5;
    assert_ne!(container[14], original_byte, "tamper must change the byte");

    // The header is authenticated as AAD (and its params drive the KDF), so a
    // tampered header must fail *authentication* — not merely produce no output.
    assert_authentication(decrypt_bytes(&container, PW).unwrap_err());
}

#[test]
fn format_version_bump_is_rejected() {
    let mut container = encrypt_bytes(&payload(1000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    container[6..8].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        decrypt_bytes(&container, PW).unwrap_err(),
        FileError::Format(FormatError::UnsupportedVersion(2))
    ));
}

#[test]
fn trailing_data_after_final_tag_fails() {
    let mut container = encrypt_bytes(&payload(1000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    container.push(0xAA);
    assert!(matches!(
        decrypt_bytes(&container, PW).unwrap_err(),
        FileError::TrailingData
    ));
}

/// A reader that returns an I/O error once `fail_at` bytes have been handed out.
struct FailingReader {
    data: Vec<u8>,
    pos: usize,
    fail_at: usize,
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.fail_at {
            return Err(io::Error::other("injected read failure"));
        }
        let avail = (self.fail_at - self.pos).min(self.data.len() - self.pos);
        let n = buf.len().min(avail);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn interrupted_encryption_leaves_no_output_and_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("interrupted.ffimzo");

    let data = payload(5000);
    let mut reader = FailingReader {
        data: data.clone(),
        pos: 0,
        fail_at: 3000, // fail mid-way through the second chunk
    };

    let err = ffimzo_files::encrypt_reader_to_path(
        &mut reader,
        5000,
        &out,
        PW,
        &opts(CipherId::Aes256Gcm),
    )
    .unwrap_err();
    assert!(matches!(err, FileError::Io(_)), "got {err:?}");

    // No output file, no leftover temp file, and no plaintext anywhere in the dir.
    assert!(!out.exists(), "output file must not exist after failure");
    assert_eq!(
        dir_entries(dir.path()),
        Vec::<String>::new(),
        "no leftover files expected"
    );
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(
            !bytes.windows(16).any(|w| w == &data[..16]),
            "plaintext leaked into a stray file"
        );
    }
}

#[test]
fn failed_decryption_writes_no_output_file() {
    let dir = tempfile::tempdir().unwrap();
    let container = encrypt_bytes(&payload(4000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    let in_path = dir.path().join("in.ffimzo");
    std::fs::write(&in_path, &container).unwrap();
    let out = dir.path().join("out.bin");

    let err = ffimzo_files::decrypt_file(&in_path, &out, b"wrong password").unwrap_err();
    assert_authentication(err);
    assert!(!out.exists(), "no output must be written on auth failure");
    assert_eq!(dir_entries(dir.path()), vec!["in.ffimzo".to_string()]);
}

#[test]
fn interrupted_decryption_leaves_no_output_file() {
    let dir = tempfile::tempdir().unwrap();
    // A container that authenticates its chunks but is missing the final tag:
    // the plaintext chunks are valid, but the whole file must still be rejected.
    let container = encrypt_bytes(&payload(4000), PW, &opts(CipherId::Aes256Gcm)).unwrap();
    let truncated = &container[..container.len() - 8];

    let out = dir.path().join("partial.bin");
    let err = ffimzo_files::decrypt_reader_to_path(&mut &truncated[..], &out, PW).unwrap_err();
    assert!(matches!(err, FileError::Truncated), "got {err:?}");
    assert!(!out.exists(), "no partial plaintext may be surfaced");
}
