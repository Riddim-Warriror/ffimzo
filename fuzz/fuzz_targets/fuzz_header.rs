#![no_main]
//! Fuzz the OMZIFF v1 container header parser and the streaming reader.
//!
//! These bytes are consumed *before* any authentication, so this is the
//! highest-value attacker-controlled surface in the project (Phase 10 doc,
//! `docs/security/08_fuzzing_approach.md`).

use libfuzzer_sys::fuzz_target;
use ffimzo_core::ContainerHeader;

fuzz_target!(|data: &[u8]| {
    // 1. The pure parser must never panic on ANY byte string, and on success the
    //    documented invariants must hold.
    if let Ok((header, consumed)) = ContainerHeader::parse(data) {
        assert_eq!(consumed, header.header_len(), "consumed != header_len");
        assert!(consumed <= data.len(), "consumed past the buffer");
        // A successfully parsed header must re-serialise to exactly the bytes it
        // came from (the header is the AAD, so this is a correctness property).
        let ser = header.serialize();
        assert_eq!(ser.as_slice(), &data[..consumed], "serialize() round-trip");
        let (again, consumed2) = ContainerHeader::parse(&ser).expect("re-parse");
        assert_eq!(again, header);
        assert_eq!(consumed2, consumed);
        // Size arithmetic must not panic for any declared length.
        let _ = header.chunk_count();
        let _ = header.minimum_container_size();
        let _ = header.expected_container_size();
        let _ = header.expected_container_size_saturating();
        let _ = header.declared_plaintext_fits(0);
        let _ = header.max_possible_plaintext_len(u64::MAX);
    }

    // 2. The reader path every decrypt goes through, fed a stream that ended
    //    anywhere (including mid-header).
    let mut cursor = std::io::Cursor::new(data);
    if let Ok((header, raw)) = ffimzo_files::read_header(&mut cursor) {
        assert_eq!(raw, header.serialize(), "read_header bytes must be the AAD");
    }
});
