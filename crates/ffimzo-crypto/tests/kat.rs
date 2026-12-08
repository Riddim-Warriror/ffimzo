//! Known-answer tests (KAT) for every cryptographic primitive used by the
//! container format.
//!
//! Each vector is transcribed from a published, authoritative source and the
//! source is cited in the test. These tests exercise `ffimzo`'s own
//! wrapper functions ([`ffimzo_crypto::aead::seal`]/[`open`] and
//! [`ffimzo_crypto::argon2id_into`]), not the underlying crates directly, so a
//! mistake in the wrapper (wrong AAD wiring, wrong tag handling, swapped
//! ciphertext/tag) is caught here.

use ffimzo_core::CipherId;
use ffimzo_crypto::aead::{open, seal};
use ffimzo_crypto::{argon2id_into, Argon2Params};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in test vector")
}

/// One AES-256-GCM known-answer case.
struct GcmCase {
    key: &'static str,
    iv: &'static str,
    pt: &'static str,
    aad: &'static str,
    ct: &'static str,
    tag: &'static str,
}

/// AES-256-GCM vectors from the NIST CAVP GCM test set.
///
/// Source: NIST, "CAVP Testing: Block Cipher Modes" — `gcmtestvectors.zip`,
/// file `gcmEncryptExtIV256.rsp` (CAVS 14.0, 2012-08-31):
/// <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes>
/// Retrieved 2026-11-04; extracted with `scripts/extract_nist_gcm_vectors.py`.
const AES_256_GCM_CASES: &[GcmCase] = &[
    // [Keylen=256][IVlen=96][PTlen=0][AADlen=0][Taglen=128], Count=0
    GcmCase {
        key: "b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4",
        iv: "516c33929df5a3284ff463d7",
        pt: "",
        aad: "",
        ct: "",
        tag: "bdc1ac884d332457a1d2664f168c76f0",
    },
    // [PTlen=128][AADlen=128], Count=0
    GcmCase {
        key: "92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b",
        iv: "ac93a1a6145299bde902f21a",
        pt: "2d71bcfa914e4ac045b2aa60955fad24",
        aad: "1e0889016f67601c8ebea4943bc23ad6",
        ct: "8995ae2e6df3dbf96fac7b7137bae67f",
        tag: "eca5aa77d51d4a0a14d9c51e1da474ab",
    },
    // [PTlen=256][AADlen=128], Count=0
    GcmCase {
        key: "37ccdba1d929d6436c16bba5b5ff34deec88ed7df3d15d0f4ddf80c0c731ee1f",
        iv: "5c1b21c8998ed6299006d3f9",
        pt: "ad4260e3cdc76bcc10c7b2c06b80b3be948258e5ef20c508a81f51e96a518388",
        aad: "22ed235946235a85a45bc5fad7140bfa",
        ct: "3b335f8b08d33ccdcad228a74700f1007542a4d1e7fc1ebe3f447fe71af29816",
        tag: "1fbf49cc46f458bf6e88f6370975e6d4",
    },
];

#[test]
fn aes256gcm_kat_against_nist_cavp() {
    for (i, case) in AES_256_GCM_CASES.iter().enumerate() {
        let key = h(case.key);
        let iv = h(case.iv);
        let pt = h(case.pt);
        let aad = h(case.aad);
        let expected_ct = h(case.ct);
        let expected_tag = h(case.tag);

        let sealed = seal(CipherId::Aes256Gcm, &key, &iv, &aad, &pt)
            .unwrap_or_else(|e| panic!("case {i} seal failed: {e}"));

        // `seal` returns ciphertext || tag (postfix tag, per the AEAD trait).
        let split = sealed.len() - 16;
        assert_eq!(&sealed[..split], &expected_ct[..], "case {i} ciphertext");
        assert_eq!(&sealed[split..], &expected_tag[..], "case {i} tag");

        let recovered = open(CipherId::Aes256Gcm, &key, &iv, &aad, &sealed)
            .unwrap_or_else(|e| panic!("case {i} open failed: {e}"));
        assert_eq!(recovered, pt, "case {i} plaintext round-trip");
    }
}

/// XChaCha20-Poly1305 AEAD vector from the XChaCha specification.
///
/// Source: S. Arciszewski, "XChaCha: eXtended-nonce ChaCha and
/// AEAD_XChaCha20_Poly1305", `draft-irtf-cfrg-xchacha-03`, Appendix A.3.1
/// (also A.1):
/// <https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt>
/// Retrieved 2026-11-04.
#[test]
fn xchacha20poly1305_kat_against_draft_vector() {
    let key = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let iv = h("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let pt = h(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173\
         73206f66202739393a204966204920636f756c64206f6666657220796f75206f\
         6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73\
         637265656e20776f756c642062652069742e",
    );
    let expected_ct = h(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e",
    );
    let expected_tag = h("c0875924c1c7987947deafd8780acf49");

    let sealed = seal(CipherId::XChaCha20Poly1305, &key, &iv, &aad, &pt).expect("seal");
    let split = sealed.len() - 16;
    assert_eq!(&sealed[..split], &expected_ct[..], "ciphertext");
    assert_eq!(&sealed[split..], &expected_tag[..], "tag");

    let recovered = open(CipherId::XChaCha20Poly1305, &key, &iv, &aad, &sealed).expect("open");
    assert_eq!(recovered, pt);
}

/// Argon2id vector from RFC 9106.
///
/// Source: RFC 9106, "Argon2 Memory-Hard Function for Password Hashing and
/// Proof-of-Work Applications", Section 5.3 (Argon2id, version 19):
/// <https://www.rfc-editor.org/rfc/rfc9106.txt>. Retrieved 2026-11-04.
///
/// Parameters: m=32 KiB, t=3, p=4, tag length 32, password 32×0x01,
/// salt 16×0x02, secret 8×0x03, associated data 12×0x04.
#[test]
fn argon2id_kat_against_rfc9106() {
    let password = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let ad = [0x04u8; 12];
    let expected = h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");

    let mut out = [0u8; 32];
    argon2id_into(
        &password,
        &salt,
        &secret,
        &ad,
        Argon2Params::new(32, 3, 4),
        &mut out,
    )
    .expect("argon2id_into");
    assert_eq!(&out[..], &expected[..]);
}

/// A negative control: the same Argon2id vector with one parameter changed must
/// not match, proving the test is actually sensitive to the parameters.
#[test]
fn argon2id_kat_is_sensitive_to_parameters() {
    let password = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let ad = [0x04u8; 12];
    let expected = h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");

    let mut out = [0u8; 32];
    argon2id_into(
        &password,
        &salt,
        &secret,
        &ad,
        Argon2Params::new(32, 2, 4),
        &mut out,
    )
    .expect("argon2id_into");
    assert_ne!(&out[..], &expected[..]);
}
