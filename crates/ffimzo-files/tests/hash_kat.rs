//! Known-answer tests for the file-hashing layer.
//!
//! SHA-256/SHA-512 values are the standard FIPS 180-4 example digests (they are
//! also the values produced by any independent implementation, e.g. Python
//! `hashlib`). BLAKE3 values come from the official BLAKE3 test-vector file.

use ffimzo_files::{hash_bytes, HashAlgorithm};

/// FIPS 180-4 known digests for the empty string and "abc".
///
/// Source: NIST FIPS 180-4 examples; cross-checked against Python `hashlib`
/// (`hashlib.sha256(b"abc").hexdigest()` etc.).
#[test]
fn sha256_and_sha512_known_answers() {
    assert_eq!(
        hash_bytes(b"", HashAlgorithm::Sha256).unwrap(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hash_bytes(b"abc", HashAlgorithm::Sha256).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hash_bytes(b"", HashAlgorithm::Sha512).unwrap(),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
         47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
    assert_eq!(
        hash_bytes(b"abc", HashAlgorithm::Sha512).unwrap(),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

/// BLAKE3 official test vectors.
///
/// Source: <https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json>
/// (retrieved 2026-11-04). The input for each case is the repeating 251-byte
/// sequence `0, 1, ..., 250, 0, ...` truncated to `input_len` bytes; the vector
/// file states "implementations should also check that the first 32 bytes match
/// their default-length output".
#[test]
fn blake3_official_vectors_32_byte_prefix() {
    let gen = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits in u8"))
            .collect()
    };
    let cases: [(usize, &str); 5] = [
        (
            0,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            1,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        ),
        (
            3,
            "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            2048,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        ),
    ];
    for (len, expected) in cases {
        assert_eq!(
            hash_bytes(&gen(len), HashAlgorithm::Blake3).unwrap(),
            expected,
            "blake3 input_len {len}"
        );
    }
}
