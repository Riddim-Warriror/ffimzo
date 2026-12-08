//! Secure password generation from the OS CSPRNG.
//!
//! Uniform sampling uses rejection sampling so every symbol of the effective
//! alphabet is equally likely (no modulo bias), *provided* the bit mask is wide
//! enough to reach the last symbol — see [`generate_from`] (review finding F5:
//! for alphabet sizes of the form `2^k + 1` the mask used to be one bit short, so
//! the final symbol could never be produced). Randomness comes only from
//! [`getrandom`].

use anyhow::{bail, Result};
use clap::ValueEnum;

/// Character sets offered by `genpass`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Charset {
    /// a–z
    Lower,
    /// A–Z
    Upper,
    /// a–z A–Z
    Alpha,
    /// a–z A–Z 0–9
    Alnum,
    /// 0–9
    Numeric,
    /// 0–9 a–f (lowercase hex)
    Hex,
    /// Alphanumeric plus common symbols
    AlnumSymbols,
    /// Full printable ASCII excluding space
    Full,
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
/// Characters that are easily confused visually.
const AMBIGUOUS: &[u8] = b"0O1lI|`'\";:,./\\{}[]()";

impl Charset {
    /// The base alphabet for this set.
    #[must_use]
    pub const fn alphabet(self) -> &'static str {
        match self {
            Charset::Lower => LOWER,
            Charset::Upper => UPPER,
            Charset::Alpha => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Charset::Alnum => {
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            }
            Charset::Numeric => DIGITS,
            Charset::Hex => "0123456789abcdef",
            Charset::AlnumSymbols => {
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.?/|~"
            }
            Charset::Full => {
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
            }
        }
    }
}

/// Build the effective alphabet, optionally removing visually ambiguous characters.
#[must_use]
pub fn build_alphabet(charset: Charset, exclude_ambiguous: bool) -> Vec<u8> {
    let base = charset.alphabet().as_bytes();
    if !exclude_ambiguous {
        return base.to_vec();
    }
    base.iter()
        .copied()
        .filter(|b| !AMBIGUOUS.contains(b))
        .collect()
}

/// Generate a password of `length` characters, uniformly from `alphabet`.
///
/// # Errors
/// Fails if `length` is zero, the alphabet is too small after filtering, or the
/// OS CSPRNG fails.
pub fn generate(length: usize, alphabet: &[u8]) -> Result<String> {
    generate_from(length, alphabet, getrandom::fill)
}

/// [`generate`] with an injectable byte source.
///
/// Kept separate so the mask/rejection logic can be driven deterministically in
/// tests: the reachability property below is about arithmetic, not entropy.
///
/// # Errors
/// As [`generate`].
fn generate_from<F>(length: usize, alphabet: &[u8], mut fill: F) -> Result<String>
where
    F: FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
{
    if length == 0 {
        bail!("length must be at least 1");
    }
    if alphabet.len() < 2 || alphabet.len() > 256 {
        bail!("effective alphabet size {} is not usable", alphabet.len());
    }
    // All-ones mask for unbiased rejection sampling: it must cover the *largest
    // index* (`len - 1`), i.e. it must be the next power of two of `len`, not of
    // `len - 1`. With `(len - 1).next_power_of_two() - 1` the mask is one bit too
    // narrow whenever `len - 1` is itself a power of two (`len` in 2, 3, 5, 9,
    // 17, 33, 65, 129, 257), so symbol `len - 1` was unreachable; for `len == 2`
    // it degenerated to a constant password.
    let mask = alphabet.len().next_power_of_two() - 1;
    let mask = u8::try_from(mask).expect("alphabet <= 256 implies mask <= 255");

    let mut out = String::with_capacity(length);
    let mut byte = [0u8; 1];
    while out.len() < length {
        fill(&mut byte)?;
        let v = byte[0] & mask;
        if let Some(&ch) = alphabet.get(usize::from(v)) {
            out.push(char::from(ch));
        }
    }
    Ok(out)
}

/// Shannon entropy of a uniformly random password from `alphabet` of `length`.
#[must_use]
pub fn entropy_bits(length: usize, alphabet_size: usize) -> f64 {
    (alphabet_size as f64).log2() * length as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn generated_password_uses_only_alphabet() {
        let alphabet = build_alphabet(Charset::Hex, false);
        let pw = generate(64, &alphabet).unwrap();
        assert_eq!(pw.len(), 64);
        assert!(pw.bytes().all(|b| alphabet.contains(&b)));
    }

    /// Review finding F5 — the test that would have caught it.
    ///
    /// Every index of every alphabet size must be reachable. The byte source
    /// cycles through all 256 values, so with a mask wide enough to cover
    /// `len - 1` every index is produced; a mask that is one bit short silently
    /// drops the final symbol (and for `len == 2` always returns symbol 0).
    #[test]
    fn every_index_is_reachable_for_alphabet_sizes_2_to_256() {
        for len in 2..=256usize {
            let alphabet: Vec<u8> = (0..len).map(|i| u8::try_from(i).unwrap()).collect();
            let mut counter: u16 = 0;
            let pw = generate_from(64 * len, &alphabet, |buf| {
                for b in buf.iter_mut() {
                    *b = u8::try_from(counter % 256).expect("mod 256 fits in u8");
                    counter = counter.wrapping_add(1);
                }
                Ok(())
            })
            .expect("generation must succeed");
            // Count *characters*, not UTF-8 bytes: alphabet bytes >= 0x80 encode
            // to two bytes each, which would over-count.
            let seen: HashSet<char> = pw.chars().collect();
            assert_eq!(
                seen.len(),
                len,
                "alphabet size {len}: only {} of {len} symbols were reachable",
                seen.len()
            );
        }
    }

    /// The same property through the public entry point, for exactly the sizes
    /// the old mask formula broke (`2^k + 1`).
    #[test]
    fn public_generate_reaches_every_symbol_for_power_of_two_plus_one_sizes() {
        for len in [2usize, 3, 5, 9, 17, 33, 65, 129] {
            let alphabet: Vec<u8> = (0..len).map(|i| u8::try_from(i).unwrap()).collect();
            let pw = generate(4096, &alphabet).unwrap();
            let seen: HashSet<char> = pw.chars().collect();
            assert_eq!(seen.len(), len, "alphabet size {len} missed a symbol");
        }
    }

    /// A `2^k + 1` alphabet must not degenerate into a constant password.
    #[test]
    fn two_symbol_alphabet_produces_both_symbols() {
        let pw = generate(256, b"ab").unwrap();
        assert!(pw.contains('a') && pw.contains('b'), "got {pw}");
    }

    #[test]
    fn exclude_ambiguous_removes_lookalikes() {
        let alphabet = build_alphabet(Charset::Alnum, true);
        for bad in b"0O1lI" {
            assert!(!alphabet.contains(bad), "ambiguous {bad} should be removed");
        }
    }

    #[test]
    fn zero_length_is_rejected() {
        assert!(generate(0, b"abc").is_err());
    }

    #[test]
    fn entropy_of_full_alnum_passphrase_is_meaningful() {
        // 62-symbol alphabet, 20 chars => ~119 bits.
        let bits = entropy_bits(20, 62);
        assert!(bits > 118.0 && bits < 120.0, "got {bits}");
    }
}
