//! Password-based key derivation: Argon2id (RFC 9106), version 0x13.
//!
//! The container stores the algorithm identifier and the three Argon2 cost
//! parameters, so a future build can decrypt files produced with weaker or
//! stronger parameters than the current default without guessing.

use argon2::{Algorithm, Argon2, AssociatedData, Params, ParamsBuilder, Version};
use ffimzo_core::KdfId;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Derived key length in bytes (256-bit key for both supported AEADs).
pub const KEY_LEN: usize = 32;

/// The three tunable Argon2id cost parameters carried in the container header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in kibibytes.
    pub m_cost: u32,
    /// Number of passes (iterations).
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub p_cost: u32,
}

impl Argon2Params {
    /// Default memory cost: 64 MiB (RFC 9106 "second recommended" option).
    pub const DEFAULT_M_COST: u32 = 64 * 1024;
    /// Default iteration count.
    pub const DEFAULT_T_COST: u32 = 3;
    /// Default lane count.
    pub const DEFAULT_P_COST: u32 = 4;

    /// The documented default parameter set (64 MiB / 3 passes / 4 lanes).
    pub const DEFAULT: Self = Self {
        m_cost: Self::DEFAULT_M_COST,
        t_cost: Self::DEFAULT_T_COST,
        p_cost: Self::DEFAULT_P_COST,
    };

    /// Construct an explicit parameter set.
    #[must_use]
    pub const fn new(m_cost: u32, t_cost: u32, p_cost: u32) -> Self {
        Self {
            m_cost,
            t_cost,
            p_cost,
        }
    }

    fn to_params(self, out_len: usize, ad: &[u8]) -> Result<Params, CryptoError> {
        let mut builder = ParamsBuilder::new();
        builder
            .m_cost(self.m_cost)
            .t_cost(self.t_cost)
            .p_cost(self.p_cost)
            .output_len(out_len);
        if !ad.is_empty() {
            builder.data(AssociatedData::new(ad)?);
        }
        builder.build().map_err(CryptoError::from)
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Argon2id raw KDF into a caller-provided output buffer.
///
/// `secret` and `ad` (associated data) are empty for normal container use; they
/// exist so the RFC 9106 test vectors, which exercise both, can be reproduced by
/// the same code path.
///
/// # Errors
/// Returns [`CryptoError::Kdf`] if the parameters or input lengths are rejected.
pub fn argon2id_into(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    params: Argon2Params,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let params = params.to_params(out.len(), ad)?;
    let context = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)?;
    context.hash_password_into(password, salt, out)?;
    Ok(())
}

/// Derive the 256-bit container key from a password and salt.
///
/// The returned key is wrapped in [`Zeroizing`] so it is overwritten on drop.
///
/// # Errors
/// Returns [`CryptoError::Kdf`] for rejected parameters, and
/// [`CryptoError::Kdf`]`(`[`argon2::Error::UnknownAlgorithm`]`)` for an
/// unsupported KDF identifier.
pub fn derive_key(
    kdf: KdfId,
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    match kdf {
        KdfId::Argon2id => {
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            argon2id_into(password, salt, &[], &[], params, &mut key[..])?;
            Ok(key)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_for_same_inputs() {
        let params = Argon2Params::new(64, 1, 1); // tiny, test-speed parameters
        let a = derive_key(KdfId::Argon2id, b"password", b"0123456789abcdef", params).unwrap();
        let b = derive_key(KdfId::Argon2id, b"password", b"0123456789abcdef", params).unwrap();
        assert_eq!(&a[..], &b[..]);
    }

    #[test]
    fn salt_changes_key() {
        let params = Argon2Params::new(64, 1, 1);
        let a = derive_key(KdfId::Argon2id, b"password", b"0123456789abcdef", params).unwrap();
        let b = derive_key(KdfId::Argon2id, b"password", b"fedcba9876543210", params).unwrap();
        assert_ne!(&a[..], &b[..]);
    }
}
