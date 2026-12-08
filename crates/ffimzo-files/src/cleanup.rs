//! Cleanup safety contract (WO37a) — **design only, fail-closed**.
//!
//! This module freezes the interface and the *read-only* policy for the ffimzo
//! cleanup suite, so that `crates/ffimzo-files/tests/cleanup.rs` and the
//! normative prose in `docs/cleanup-safety-contract.md` compile and run **before
//! any code that deletes, moves or quarantines a real file exists**. WO37b
//! supplies the read-only scanner; WO37c supplies the destructive backend. Every
//! entry point in this module that could mutate the filesystem returns
//! [`CleanupError::Unimplemented`].
//!
//! What is real here is read-only policy: declared-root authority, component-wise
//! containment, member classification over an already-obtained metadata snapshot,
//! plan fingerprints and staleness, and the plan-bound consent token. Nothing in
//! this module opens a file for writing, moves, unlinks, overwrites or
//! quarantines anything, and nothing here crosses a mount.
//!
//! The invariant this module encodes, with its domain, is stated verbatim in
//! `docs/cleanup-safety-contract.md` §2. It is *not* an unconditional "never
//! deletes outside a declared root" promise; the domain bounds it.

use std::path::{Component, Path, PathBuf};

use crate::shred::{PROTECTED_EXACT, PROTECTED_PREFIXES};

/// The shred media caveat, reused **verbatim**. A cleanup surface must not
/// invent a weaker or a stronger claim than the overwrite primitive makes.
pub use crate::shred::CAVEAT;

/// The refusal vocabulary. Each variant names exactly one safety property that
/// the contract requires; a front end maps a variant to a message, never the
/// reverse. This type is stable: WO37b and WO37c must not add a silent fallback
/// path that returns `Ok` where a variant is required.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CleanupError {
    /// The read-only scanner (WO37b) or the destructive backend (WO37c) does not
    /// exist yet. Fail closed; never substitute a weaker action.
    #[error("cleanup backend not implemented in this order (WO37b/WO37c)")]
    Unimplemented,
    /// A declared root was refused before any scan. The static string is the
    /// human reason; it is part of the contract, not a formatted path.
    #[error("declared root refused: {0}")]
    RootRefused(&'static str),
    /// A candidate is not strictly beneath the declared root (includes the root
    /// itself and every prefix sibling).
    #[error("candidate is not strictly beneath the declared root")]
    NotBeneathRoot,
    /// A `..` component appeared in a root or candidate path.
    #[error("parent traversal (..) is refused")]
    ParentTraversal,
    /// A symlink (live or dangling) at the leaf or in a parent position.
    #[error("symlink refused; never followed")]
    SymlinkRefused,
    /// A regular file whose `nlink != 1`: writing it affects other names, and
    /// removing one name does not remove the others.
    #[error("regular file with nlink != 1 refused (hard link)")]
    HardLinkRefused,
    /// A device, socket or FIFO.
    #[error("special object refused (device/socket/FIFO)")]
    SpecialObjectRefused,
    /// A selected member is unsafe; the whole package is rejected.
    #[error("unsafe member in the selection")]
    UnsafeMember,
    /// A mount boundary (including a same-device bind mount) would be crossed.
    #[error("mount boundary crossed")]
    MountBoundary,
    /// A network/FUSE/overlay/unknown filesystem, which fails closed.
    #[error("filesystem refused: {0}")]
    UnsupportedFilesystem(&'static str),
    /// Duplicate or overlapping selections, or a candidate beneath an already
    /// admitted directory.
    #[error("overlapping or duplicate selection refused")]
    OverlappingSelection,
    /// A candidate's identity, type, link count or size changed after the plan
    /// was frozen. Apply must refuse; the plan must be rebuilt.
    #[error("plan is stale: a candidate changed after the plan was frozen")]
    PlanStale,
    /// The journal could not be written. No new destructive operation may start.
    #[error("journal write failed; no further operation may start")]
    JournalFailed,
    /// Consent is absent, or bound to a different plan.
    #[error("consent missing or bound to a different plan")]
    NoConsent,
    /// The quarantine destination already holds an entry for this candidate.
    #[error("quarantine destination is occupied")]
    QuarantineOccupied,
    /// A quarantine move would cross a device boundary; there is no copy+delete
    /// fallback, so it is refused.
    #[error("cross-device quarantine move refused (no copy+delete fallback)")]
    CrossDevice,
    /// An irreversible (unlink) mode was requested without naming the root.
    #[error("irreversible mode requires naming the declared root")]
    IrreversibleConsentRequired,
}

/// The raw object kind read from `lstat`/`symlink_metadata`. `Other` is the
/// catch-all for devices, sockets and FIFOs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Symlink,
    Directory,
    RegularFile,
    Other,
}

/// The object kinds cleanup v1 is willing to act on at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberKind {
    RegularFile,
    Directory,
}

/// A metadata snapshot. This is the *only* input to the pure policy below, so
/// the policy can be tested without a traversal, a root fd or a deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberStat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub size: u64,
    pub kind: FileKind,
}

/// Build a [`MemberStat`] from an already-obtained [`std::fs::Metadata`]. Callers
/// must pass `symlink_metadata` when the object might be a link.
#[cfg(unix)]
pub fn member_stat(meta: &std::fs::Metadata) -> MemberStat {
    use std::os::unix::fs::MetadataExt;
    let ft = meta.file_type();
    let kind = if ft.is_symlink() {
        FileKind::Symlink
    } else if ft.is_dir() {
        FileKind::Directory
    } else if ft.is_file() {
        FileKind::RegularFile
    } else {
        FileKind::Other
    };
    MemberStat {
        dev: meta.dev(),
        ino: meta.ino(),
        mode: meta.mode(),
        nlink: meta.nlink(),
        size: meta.size(),
        kind,
    }
}

/// Classify a snapshot into an admissible member, or the exact refusal. v1
/// refuses live and dangling symlinks, parent symlinks, magic links,
/// `nlink != 1` regular files, devices, FIFOs and sockets.
pub fn classify(stat: &MemberStat) -> Result<MemberKind, CleanupError> {
    match stat.kind {
        FileKind::Symlink => Err(CleanupError::SymlinkRefused),
        FileKind::Directory => Ok(MemberKind::Directory),
        FileKind::RegularFile => {
            if stat.nlink != 1 {
                Err(CleanupError::HardLinkRefused)
            } else {
                Ok(MemberKind::RegularFile)
            }
        }
        FileKind::Other => Err(CleanupError::SpecialObjectRefused),
    }
}

/// A declared root is an **authority**, not a string prefix: absolute, canonical,
/// link-free, explicitly declared, never the root itself as a target, and never
/// a system tree or the home directory or one of its ancestors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredRoot {
    path: PathBuf,
}

fn normalise(path: &Path) -> PathBuf {
    path.components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect()
}

fn root_refusal(path: &Path) -> Option<&'static str> {
    if path.parent().is_none() {
        return Some("the filesystem root is never a cleanup root");
    }
    if PROTECTED_EXACT.iter().any(|p| path == Path::new(p)) {
        return Some("a system root (exact deny)");
    }
    if PROTECTED_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return Some("a system tree (deny prefix)");
    }
    if let Some(home) = std::env::var_os("HOME") {
        if PathBuf::from(home).starts_with(path) {
            return Some("the home directory or one of its ancestors");
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if exe.parent() == Some(path) {
            return Some("the program's own directory");
        }
    }
    None
}

impl DeclaredRoot {
    /// Validate and freeze a declared root. This is read-only: it canonicalises
    /// and inspects the path, and writes nothing.
    pub fn declare(path: &Path) -> Result<Self, CleanupError> {
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(CleanupError::ParentTraversal);
        }
        if !path.is_absolute() {
            return Err(CleanupError::RootRefused(
                "root must be an absolute, explicitly declared path",
            ));
        }
        let normalised = normalise(path);
        let canonical = std::fs::canonicalize(&normalised)
            .map_err(|_| CleanupError::RootRefused("root does not exist or is not reachable"))?;
        if canonical != normalised {
            return Err(CleanupError::RootRefused(
                "root is not canonical (contains a link, alias or . component)",
            ));
        }
        if let Some(reason) = root_refusal(&canonical) {
            return Err(CleanupError::RootRefused(reason));
        }
        Ok(Self { path: canonical })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Strict, component-wise containment. `starts_with` compares whole path
    /// components, so `/a/cache-old` is **not** beneath `/a/cache`; the root
    /// itself is not beneath itself.
    pub fn contains(&self, candidate: &Path) -> bool {
        match candidate.strip_prefix(&self.path) {
            Ok(rest) => !rest.as_os_str().is_empty(),
            Err(_) => false,
        }
    }
}

/// One approved candidate entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub path: PathBuf,
    pub relative: PathBuf,
    pub kind: MemberKind,
    pub stat: MemberStat,
}

/// A frozen set of approved candidates beneath one [`DeclaredRoot`]. Building a
/// plan is read-only; WO37b produces one from a scan, and the tests build one
/// directly.
#[derive(Clone, Debug)]
pub struct Plan {
    root: DeclaredRoot,
    candidates: Vec<Candidate>,
}

impl Plan {
    pub fn empty(root: DeclaredRoot) -> Self {
        Self {
            root,
            candidates: Vec::new(),
        }
    }

    pub fn root(&self) -> &DeclaredRoot {
        &self.root
    }

    pub fn candidates(&self) -> &[Candidate] {
        &self.candidates
    }

    /// Admit one candidate. Every refusal here is a safety property: `..`, a
    /// path outside the root (including a prefix sibling or the root itself), an
    /// unsafe member, a duplicate, or a child beneath an admitted directory.
    pub fn admit(&mut self, path: &Path, stat: MemberStat) -> Result<(), CleanupError> {
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(CleanupError::ParentTraversal);
        }
        let kind = classify(&stat)?;
        if !self.root.contains(path) {
            return Err(CleanupError::NotBeneathRoot);
        }
        for existing in &self.candidates {
            if existing.path == path {
                return Err(CleanupError::OverlappingSelection);
            }
            if existing.kind == MemberKind::Directory && path.starts_with(&existing.path) {
                return Err(CleanupError::OverlappingSelection);
            }
        }
        let relative = path
            .strip_prefix(&self.root.path)
            .expect("contains() checked this")
            .to_path_buf();
        self.candidates.push(Candidate {
            path: path.to_path_buf(),
            relative,
            kind,
            stat,
        });
        Ok(())
    }

    /// A stable digest of the exact approved set, in admission order. Consent is
    /// bound to this string: changing a root, a candidate or the order produces a
    /// different fingerprint, and the old consent no longer authorises anything.
    pub fn fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(self.root.path.as_os_str().as_encoded_bytes());
        hasher.update(b"\0");
        for c in &self.candidates {
            hasher.update(c.relative.as_os_str().as_encoded_bytes());
            hasher.update(&c.stat.dev.to_le_bytes());
            hasher.update(&c.stat.ino.to_le_bytes());
            hasher.update(&[match c.kind {
                MemberKind::RegularFile => 1,
                MemberKind::Directory => 2,
            }]);
            hasher.update(&c.stat.size.to_le_bytes());
            hasher.update(&c.stat.nlink.to_le_bytes());
            hasher.update(b"\0");
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Re-read every candidate and compare **identity**, not existence: a
    /// replacement file with the same bytes but a different inode, a changed
    /// link count, a changed size, or a changed type invalidates the plan. This
    /// is read-only. WO37c must call it immediately before any mutation.
    pub fn verify_unchanged(&self) -> Result<(), CleanupError> {
        for c in &self.candidates {
            let meta = std::fs::symlink_metadata(&c.path).map_err(|_| CleanupError::PlanStale)?;
            #[cfg(unix)]
            let now = member_stat(&meta);
            #[cfg(not(unix))]
            let now = {
                let _ = &meta;
                return Err(CleanupError::Unimplemented);
            };
            if now.dev != c.stat.dev || now.ino != c.stat.ino || now.kind != c.stat.kind {
                return Err(CleanupError::PlanStale);
            }
            if c.kind == MemberKind::RegularFile && (now.nlink != 1 || now.size != c.stat.size) {
                return Err(CleanupError::PlanStale);
            }
        }
        Ok(())
    }
}

/// How an approved candidate is removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyMode {
    /// Reversible: a same-filesystem, no-replace move into a private quarantine.
    Quarantine,
    /// Irreversible: a permanent unlink. Needs the root named explicitly.
    Unlink,
}

/// A consent token is the *core-enforced* gate, not a UI checkbox. It is bound to
/// one plan fingerprint and one mode; a plan edited after consent produces a
/// different fingerprint and the token no longer authorises anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentToken {
    fingerprint: String,
    mode: ApplyMode,
}

impl ConsentToken {
    /// Consent for the reversible quarantine mode.
    pub fn grant_quarantine(plan: &Plan) -> Self {
        Self {
            fingerprint: plan.fingerprint(),
            mode: ApplyMode::Quarantine,
        }
    }

    /// Consent for the irreversible unlink mode. `acknowledge_root` must equal
    /// the declared root's path, so a bare "yes" cannot authorise it.
    pub fn grant_unlink(plan: &Plan, acknowledge_root: &str) -> Result<Self, CleanupError> {
        if acknowledge_root != plan.root().path().to_string_lossy() {
            return Err(CleanupError::IrreversibleConsentRequired);
        }
        Ok(Self {
            fingerprint: plan.fingerprint(),
            mode: ApplyMode::Unlink,
        })
    }

    pub fn mode(&self) -> ApplyMode {
        self.mode
    }

    pub fn authorises(&self, plan: &Plan) -> bool {
        self.fingerprint == plan.fingerprint()
    }
}

/// The outcome states a destructive run must report. "Unknown" is a first-class
/// state: an interrupted operation that cannot be reconciled against the journal
/// is not silently counted as completed or as failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub completed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub unknown: usize,
}

/// A local, versioned cleanup package with provenance and a licence. Rules are
/// never a copy of a proprietary cleaner's database or UI assets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub id: String,
    pub rules_version: String,
    pub provenance: String,
    pub licence: String,
}

/// A versioned rule set. `validate` refuses a package with no provenance or no
/// licence, so an unlicensed rule set cannot reach a scan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleSet {
    pub packages: Vec<Package>,
}

impl RuleSet {
    pub fn validate(&self) -> Result<(), CleanupError> {
        for p in &self.packages {
            if p.provenance.trim().is_empty() || p.licence.trim().is_empty() {
                return Err(CleanupError::RootRefused(
                    "every cleanup package needs provenance and a licence",
                ));
            }
        }
        Ok(())
    }
}

/// A private, same-filesystem quarantine. `restore` and `purge` are the two
/// operations that reverse or finalise a quarantine move; both are WO37c.
#[derive(Clone, Debug)]
pub struct Quarantine {
    root: DeclaredRoot,
    manifest: PathBuf,
}

impl Quarantine {
    pub fn new(root: DeclaredRoot, manifest: PathBuf) -> Self {
        Self { root, manifest }
    }

    pub fn root(&self) -> &DeclaredRoot {
        &self.root
    }

    pub fn manifest(&self) -> &Path {
        &self.manifest
    }

    pub fn restore(&self, _journal: &mut impl std::io::Write) -> Result<ApplyReport, CleanupError> {
        Err(CleanupError::Unimplemented)
    }

    pub fn purge(&self, _journal: &mut impl std::io::Write) -> Result<ApplyReport, CleanupError> {
        Err(CleanupError::Unimplemented)
    }
}

/// The media classification is a **sysfs hint**, never proof of the storage
/// model or of overwrite effectiveness. See [`CAVEAT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaHint {
    Rotational,
    NonRotational,
    Unknown,
}

impl MediaHint {
    pub fn label(self) -> &'static str {
        match self {
            MediaHint::Rotational => {
                "rotational (HDD hint only; snapshots/remapping still possible)"
            }
            MediaHint::NonRotational => "non-rotational (SSD/flash: overwrite is NOT sanitisation)",
            MediaHint::Unknown => "unknown: rotational property unavailable",
        }
    }
}

/// **WO37b.** Produce a read-only plan from a rule set. Not implemented here.
pub fn scan(_root: &DeclaredRoot, _rules: &RuleSet) -> Result<Plan, CleanupError> {
    Err(CleanupError::Unimplemented)
}

/// **WO37c.** Apply an approved plan. The read-only validation chain runs first —
/// consent, then plan staleness — so a missing or mismatched token and a stale
/// plan are refused with their exact variant even before the backend exists. The
/// mutation itself is not implemented here.
pub fn apply(
    plan: &Plan,
    consent: &ConsentToken,
    journal: &mut impl std::io::Write,
) -> Result<ApplyReport, CleanupError> {
    if !consent.authorises(plan) {
        return Err(CleanupError::NoConsent);
    }
    plan.verify_unchanged()?;
    let _ = (consent.mode(), journal);
    Err(CleanupError::Unimplemented)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat(kind: FileKind, nlink: u64) -> MemberStat {
        MemberStat {
            dev: 1,
            ino: 2,
            mode: 0o100644,
            nlink,
            size: 3,
            kind,
        }
    }

    #[test]
    fn classify_refuses_links_and_special_objects() {
        assert_eq!(
            classify(&stat(FileKind::Symlink, 1)),
            Err(CleanupError::SymlinkRefused)
        );
        assert_eq!(
            classify(&stat(FileKind::RegularFile, 2)),
            Err(CleanupError::HardLinkRefused)
        );
        assert_eq!(
            classify(&stat(FileKind::Other, 1)),
            Err(CleanupError::SpecialObjectRefused)
        );
        assert_eq!(
            classify(&stat(FileKind::RegularFile, 1)),
            Ok(MemberKind::RegularFile)
        );
        assert_eq!(
            classify(&stat(FileKind::Directory, 3)),
            Ok(MemberKind::Directory)
        );
    }

    #[test]
    fn declared_root_refuses_traversal_and_relative_paths() {
        assert_eq!(
            DeclaredRoot::declare(Path::new("a/../b")).unwrap_err(),
            CleanupError::ParentTraversal
        );
        assert!(matches!(
            DeclaredRoot::declare(Path::new("relative/dir")).unwrap_err(),
            CleanupError::RootRefused(_)
        ));
    }

    #[test]
    fn containment_is_component_wise_not_a_string_prefix() {
        let root = DeclaredRoot {
            path: PathBuf::from("/a/cache"),
        };
        assert!(root.contains(Path::new("/a/cache/f")));
        assert!(!root.contains(Path::new("/a/cache")));
        assert!(!root.contains(Path::new("/a/cache-old/f")));
        assert!(!root.contains(Path::new("/a/cachex")));
    }

    #[test]
    fn package_without_licence_is_refused() {
        let mut rules = RuleSet::default();
        rules.packages.push(Package {
            id: "browser-cache".into(),
            rules_version: "1".into(),
            provenance: "upstream docs".into(),
            licence: "".into(),
        });
        assert!(rules.validate().is_err());
    }
}
