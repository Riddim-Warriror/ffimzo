//! Decryption cost policy — **a reader policy, not part of the wire format.**
//!
//! The three Argon2id cost parameters (`m_cost`, `t_cost`, `p_cost`) are chosen
//! by whoever *wrote* the container. Because the header is only authenticated as
//! associated data, the parameters are used to derive the key **before** any tag
//! can be checked: a hostile container therefore picks how much CPU and RAM the
//! *reader* spends before it can reject the file (security review
//! `docs/security/05_phase5_review.md`, findings F1 and F2).
//!
//! The fix is deliberately split in two:
//!
//! * the **format** stays permissive — a legitimate sender may want (or need) a
//!   high cost, and `docs/security/03_file_format_v1.md` must not reject it;
//! * the **reader** applies the documented ceiling below, and offers an explicit
//!   opt-out (`--allow-kdf-cost` in the CLI, [`KdfCostLimits::UNLIMITED`] in the
//!   library) for a container the user trusts.
//!
//! Nothing in this module changes a single byte of a container. It is a policy a
//! decryptor applies to a header it has already parsed, and it is recorded as
//! such in `03_file_format_v1.md` §10.1 and in `SECURITY.md`.
//!
//! # Defaults and rationale
//!
//! | limit | default | rationale |
//! |---|---|---|
//! | `max_m_cost` | `1_048_576` KiB (1 GiB) | 16x the tool's own default of 64 MiB: room for a deliberate high-cost file, while a hostile header can no longer ask a 3.7 GB host for 4 TiB. |
//! | `max_t_cost` | `64` | 21x the tool's own default of 3 passes; bounds the pass count an attacker can multiply the memory cost by. |
//! | `max_p_cost` | `64` | Lanes only partition memory (the vendored Argon2 crate is built without its `parallel` feature), so this is a sanity bound, not a resource bound. |
//! | `max_total_work` | `1 << 21` KiB-passes (2,097,152 = **2 GiB-passes**, ≈4.5 s here) | The real bound: `m_cost * t_cost` is proportional to wall-clock KDF time (~0.14 s per 64 MiB pass on the reference aarch64 host). Bounding memory and iterations *separately* still allows 64 GiB-passes (~2.5 min) — the work budget is what makes the defender's worst case small. |
//!
//! The tool's own defaults (65536 KiB / 3 passes / 4 lanes = 196 608 KiB-passes)
//! sit comfortably inside every limit: 16x headroom on memory, 21x on iterations
//! and ~10.7x on total work.

use core::fmt;

/// Which Argon2id cost bound a container violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CostField {
    /// `m_cost`, the Argon2id memory cost in kibibytes.
    Memory,
    /// `t_cost`, the Argon2id iteration (pass) count.
    Iterations,
    /// `p_cost`, the Argon2id lane count.
    Parallelism,
    /// `m_cost * t_cost`, the total KDF work in kibibyte-passes.
    TotalWork,
}

impl CostField {
    /// The header field name, as it appears in the spec's offset table.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            CostField::Memory => "m_cost",
            CostField::Iterations => "t_cost",
            CostField::Parallelism => "p_cost",
            CostField::TotalWork => "m_cost * t_cost",
        }
    }

    /// The unit of the value and of the limit.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            CostField::Memory => "KiB",
            CostField::Iterations => "passes",
            CostField::Parallelism => "lanes",
            CostField::TotalWork => "KiB-passes",
        }
    }
}

impl fmt::Display for CostField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A parsed header whose declared Argon2id cost exceeds the reader's policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfCostExceeded {
    /// The bound that was exceeded.
    pub field: CostField,
    /// The value the container declared.
    pub value: u64,
    /// The limit the reader applies.
    pub limit: u64,
}

impl fmt::Display for KdfCostExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Argon2id {} {} {} exceeds the {} {} limit",
            self.field.name(),
            self.value,
            self.field.unit(),
            self.limit,
            self.field.unit()
        )
    }
}

impl std::error::Error for KdfCostExceeded {}

/// Ceilings a decryptor applies to the Argon2id cost declared in a header.
///
/// See the module docs for the defaults and their rationale. Use
/// [`KdfCostLimits::UNLIMITED`] to accept whatever the header declares (the CLI
/// does this for `--allow-kdf-cost`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfCostLimits {
    /// Largest accepted `m_cost`, in kibibytes.
    pub max_m_cost: u32,
    /// Largest accepted `t_cost`, in passes.
    pub max_t_cost: u32,
    /// Largest accepted `p_cost`, in lanes.
    pub max_p_cost: u32,
    /// Largest accepted total work, `m_cost * t_cost`, in kibibyte-passes.
    pub max_total_work: u64,
}

impl KdfCostLimits {
    /// The documented default decryption policy (see the module docs).
    pub const DEFAULT: Self = Self {
        max_m_cost: 1_048_576,
        max_t_cost: 64,
        max_p_cost: 64,
        max_total_work: 1 << 21,
    };

    /// No ceiling at all: accept whatever the header declares.
    ///
    /// This is the explicit opt-out for a container the caller trusts. It
    /// re-opens the resource-exhaustion surface of review findings F1/F2, so a
    /// caller that uses it should say so (the CLI prints a warning).
    pub const UNLIMITED: Self = Self {
        max_m_cost: u32::MAX,
        max_t_cost: u32::MAX,
        max_p_cost: u32::MAX,
        max_total_work: u64::MAX,
    };

    /// Whether this policy imposes no ceiling at all.
    #[must_use]
    pub const fn is_unlimited(&self) -> bool {
        self.max_m_cost == u32::MAX
            && self.max_t_cost == u32::MAX
            && self.max_p_cost == u32::MAX
            && self.max_total_work == u64::MAX
    }

    /// Check a header's declared Argon2id parameters against this policy.
    ///
    /// Returns the *first* violated bound, checking memory, then iterations,
    /// then lanes, then the combined work budget.
    ///
    /// # Errors
    /// [`KdfCostExceeded`] naming the offending field, its value and the limit.
    pub fn check(&self, m_cost: u32, t_cost: u32, p_cost: u32) -> Result<(), KdfCostExceeded> {
        let over = |field, value, limit| KdfCostExceeded {
            field,
            value,
            limit,
        };
        if m_cost > self.max_m_cost {
            return Err(over(
                CostField::Memory,
                u64::from(m_cost),
                u64::from(self.max_m_cost),
            ));
        }
        if t_cost > self.max_t_cost {
            return Err(over(
                CostField::Iterations,
                u64::from(t_cost),
                u64::from(self.max_t_cost),
            ));
        }
        if p_cost > self.max_p_cost {
            return Err(over(
                CostField::Parallelism,
                u64::from(p_cost),
                u64::from(self.max_p_cost),
            ));
        }
        // Cannot overflow: both operands are u32, so the product is < 2^64.
        let work = u64::from(m_cost) * u64::from(t_cost);
        if work > self.max_total_work {
            return Err(over(CostField::TotalWork, work, self.max_total_work));
        }
        Ok(())
    }
}

impl Default for KdfCostLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tool's own defaults must always be accepted, with no flag needed.
    #[test]
    fn default_policy_accepts_the_tool_defaults() {
        let d = KdfCostLimits::DEFAULT;
        // The tool's own default, accepted with no flag.
        assert!(d.check(64 * 1024, 3, 4).is_ok());
        // Headroom, not a knife edge: 10x the default memory cost at the default
        // iteration count is inside every ceiling, including the work budget.
        assert!(d.check(640 * 1024, 3, 4).is_ok());
        // 2 GiB is *outside* the default memory ceiling (and would need
        // --allow-kdf-cost): the point is that the ceiling is a policy the
        // operator can lift, not a format rule.
        assert!(
            d.check(2 * 1024 * 1024, 1, 4).is_err(),
            "2 GiB is over the default memory ceiling"
        );
    }

    #[test]
    fn default_policy_rejects_hostile_values() {
        let d = KdfCostLimits::DEFAULT;
        assert_eq!(
            d.check(u32::MAX, 1, 1),
            Err(KdfCostExceeded {
                field: CostField::Memory,
                value: u64::from(u32::MAX),
                limit: 1_048_576,
            })
        );
        assert_eq!(
            d.check(64, u32::MAX, 1),
            Err(KdfCostExceeded {
                field: CostField::Iterations,
                value: u64::from(u32::MAX),
                limit: 64,
            })
        );
        assert_eq!(
            d.check(64 * 1024, 1, 1000),
            Err(KdfCostExceeded {
                field: CostField::Parallelism,
                value: 1000,
                limit: 64,
            })
        );
    }

    /// The combined budget is the bound that actually caps wall-clock time: a
    /// header inside both the memory and the iteration ceilings can still ask for
    /// minutes of KDF work.
    #[test]
    fn total_work_budget_catches_values_the_individual_limits_allow() {
        let d = KdfCostLimits::DEFAULT;
        let m = d.max_m_cost; // exactly the memory ceiling
                              // One and two passes at the memory ceiling are inside the budget (two is
                              // exactly on it: 2 * 1_048_576 KiB-passes).
        assert!(d.check(m, 1, 1).is_ok());
        assert!(d.check(m, 2, 1).is_ok());
        // Three passes is over the budget while still inside both the memory and
        // the iteration ceilings — which is exactly why the budget exists.
        assert_eq!(
            d.check(m, 3, 1),
            Err(KdfCostExceeded {
                field: CostField::TotalWork,
                value: u64::from(m) * 3,
                limit: d.max_total_work,
            })
        );
        // The iteration ceiling is still enforced on its own, even when the work
        // it implies would be cheap (one pass at the minimum memory cost).
        assert_eq!(
            d.check(8, 65, 1),
            Err(KdfCostExceeded {
                field: CostField::Iterations,
                value: 65,
                limit: 64,
            })
        );
    }

    #[test]
    fn unlimited_policy_accepts_anything_and_reports_itself() {
        let u = KdfCostLimits::UNLIMITED;
        assert!(u.is_unlimited());
        assert!(u.check(u32::MAX, u32::MAX, u32::MAX).is_ok());
        assert!(!KdfCostLimits::DEFAULT.is_unlimited());
    }

    #[test]
    fn messages_name_the_value_and_the_limit() {
        let err = KdfCostLimits::DEFAULT.check(64, u32::MAX, 1).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("t_cost"), "{text}");
        assert!(text.contains("4294967295"), "{text}");
        assert!(text.contains("64 passes"), "{text}");
    }
}
