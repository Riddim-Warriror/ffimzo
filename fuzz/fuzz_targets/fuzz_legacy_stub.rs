#![no_main]
//! Fuzz the `ffimzo-legacy` boundary crate.
//!
//! **There is no legacy parser here to fuzz.** `ffimzo-legacy` is a boundary
//! stub (`legacy_read_supported() == false`; `decrypt_legacy` always returns
//! `NotImplemented`), so the only honest thing a target can add is evidence that
//! the stub cannot be driven to panic by arbitrary bytes or an arbitrary
//! passphrase. It says nothing about any legacy format.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Split the input arbitrarily: the first half is the "file", the rest the
    // "passphrase". Both are attacker-controlled in a hostile invocation.
    let mid = data.len() / 2;
    let (file, passphrase) = data.split_at(mid);
    let result = ffimzo_legacy::decrypt_legacy(file, passphrase);
    assert_eq!(result, Err(ffimzo_legacy::LegacyError::NotImplemented));
    assert!(!ffimzo_legacy::legacy_read_supported());
});
