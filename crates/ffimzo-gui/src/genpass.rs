//! Password generation and strength estimation for the GUI.
//!
//! This mirrors `crates/ffimzo-cli/src/genpass.rs` — the same alphabets and the
//! same *fixed* rejection-sampling mask (review finding F5: the mask must cover
//! the largest index, `len - 1`, not `len - 1` rounded up, otherwise the final
//! symbol is unreachable and a two-symbol alphabet degenerates to a constant).
//! The reachability property is re-tested here so the GUI cannot silently drift
//! from the CLI's corrected behaviour without a failing test.
//!
//! Randomness comes only from the OS CSPRNG ([`getrandom`]); no key or password
//! bytes are ever formatted into a message here.

use anyhow::{bail, Result};

/// Character sets offered by the generator (the same names as the CLI).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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
    /// 0–9 a–f
    Hex,
    /// Alphanumeric plus common symbols
    AlnumSymbols,
    /// Full printable ASCII excluding space
    Full,
}

impl Charset {
    /// All variants, in menu order.
    pub const ALL: [Charset; 8] = [
        Charset::AlnumSymbols,
        Charset::Alnum,
        Charset::Alpha,
        Charset::Lower,
        Charset::Upper,
        Charset::Numeric,
        Charset::Hex,
        Charset::Full,
    ];

    /// The base alphabet for this set.
    #[must_use]
    pub const fn alphabet(self) -> &'static str {
        match self {
            Charset::Lower => "abcdefghijklmnopqrstuvwxyz",
            Charset::Upper => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Charset::Alpha => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Charset::Alnum => {
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            }
            Charset::Numeric => "0123456789",
            Charset::Hex => "0123456789abcdef",
            Charset::AlnumSymbols => {
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.?/|~"
            }
            Charset::Full => {
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
            }
        }
    }

    /// Human label for the menu.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Charset::Lower => "lower (a-z)",
            Charset::Upper => "upper (A-Z)",
            Charset::Alpha => "alpha (a-z A-Z)",
            Charset::Alnum => "alnum (a-z A-Z 0-9)",
            Charset::Numeric => "numeric (0-9)",
            Charset::Hex => "hex (0-9 a-f)",
            Charset::AlnumSymbols => "alnum + symbols",
            Charset::Full => "full printable ASCII",
        }
    }
}

/// Characters that are easily confused visually.
const AMBIGUOUS: &[u8] = b"0O1lI|`'\\\";:,./\\\\{}[]()";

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
/// Fails if `length` is zero, the alphabet is too small, or the OS CSPRNG fails.
pub fn generate(length: usize, alphabet: &[u8]) -> Result<String> {
    generate_from(length, alphabet, getrandom::fill)
}

/// [`generate`] with an injectable byte source (so the mask/rejection logic can
/// be driven deterministically in tests).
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
    // The mask must cover the largest index (`len - 1`): `next_power_of_two(len)`,
    // not of `len - 1`. See the module docs.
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
    if alphabet_size < 2 {
        return 0.0;
    }
    (alphabet_size as f64).log2() * length as f64
}

/// A coarse strength band derived from the entropy estimate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Strength {
    /// < 28 bits.
    VeryWeak,
    /// 28–35 bits.
    Weak,
    /// 36–59 bits.
    Fair,
    /// 60–127 bits.
    Strong,
    /// >= 128 bits.
    VeryStrong,
}

impl Strength {
    /// Classify an entropy estimate in bits.
    #[must_use]
    pub fn from_bits(bits: f64) -> Self {
        if bits < 28.0 {
            Strength::VeryWeak
        } else if bits < 36.0 {
            Strength::Weak
        } else if bits < 60.0 {
            Strength::Fair
        } else if bits < 128.0 {
            Strength::Strong
        } else {
            Strength::VeryStrong
        }
    }

    /// Label for the UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Strength::VeryWeak => "very weak",
            Strength::Weak => "weak",
            Strength::Fair => "fair",
            Strength::Strong => "strong",
            Strength::VeryStrong => "very strong",
        }
    }

    /// Fraction (0..=1) used to fill the strength meter.
    #[must_use]
    pub fn fraction(self) -> f32 {
        match self {
            Strength::VeryWeak => 0.1,
            Strength::Weak => 0.3,
            Strength::Fair => 0.5,
            Strength::Strong => 0.75,
            Strength::VeryStrong => 1.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn labels_unique() {
        let mut seen = HashSet::new();
        for c in Charset::ALL {
            assert!(seen.insert(c.label()), "duplicate label {}", c.label());
        }
    }

    #[test]
    fn charset_labels_are_unique() {
        labels_unique();
    }

    /// The F5 property, re-asserted for the GUI's own generator.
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
            let seen: HashSet<char> = pw.chars().collect();
            assert_eq!(seen.len(), len, "alphabet size {len} missed a symbol");
        }
    }

    #[test]
    fn two_symbol_alphabet_produces_both_symbols() {
        let pw = generate(256, b"ab").unwrap();
        assert!(pw.contains('a') && pw.contains('b'), "got {pw}");
    }

    #[test]
    fn zero_length_is_rejected() {
        assert!(generate(0, b"abc").is_err());
    }

    #[test]
    fn exclude_ambiguous_removes_lookalikes() {
        let alphabet = build_alphabet(Charset::Alnum, true);
        for bad in b"0O1lI" {
            assert!(!alphabet.contains(bad), "ambiguous {bad} should be removed");
        }
    }

    #[test]
    fn strength_bands_are_monotonic() {
        assert_eq!(Strength::from_bits(10.0), Strength::VeryWeak);
        assert_eq!(Strength::from_bits(30.0), Strength::Weak);
        assert_eq!(Strength::from_bits(50.0), Strength::Fair);
        assert_eq!(Strength::from_bits(100.0), Strength::Strong);
        assert_eq!(Strength::from_bits(200.0), Strength::VeryStrong);
        let mut last = 0.0;
        for b in [10.0, 30.0, 50.0, 100.0, 200.0] {
            let f = Strength::from_bits(b).fraction();
            assert!(f >= last, "fraction must not decrease");
            last = f;
        }
    }

    #[test]
    fn entropy_of_alnum20_is_about_119_bits() {
        let bits = entropy_bits(20, 62);
        assert!(bits > 118.0 && bits < 120.0, "got {bits}");
    }
}
