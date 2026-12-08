//! Decoy generation integration tests: dry-run writes nothing, confirmation is
//! required, the manifest matches what was written, nothing is ever overwritten,
//! and the filler contains none of the seed material.

use std::fs;
use std::path::{Path, PathBuf};

use ffimzo_files::decoy::{self, DecoyOptions, Entropy};
use ffimzo_files::FileError;
use tempfile::TempDir;

/// A deterministic "entropy" source: an incrementing counter. Re-running a plan
/// with a fresh instance reproduces exactly the same names, which is how the
/// overwrite refusal is tested without racing a real CSPRNG.
struct Counter(u8);

impl Entropy for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), FileError> {
        for b in out {
            self.0 = self.0.wrapping_add(37);
            *b = self.0;
        }
        Ok(())
    }
}

fn small_opts(count: u32) -> DecoyOptions {
    DecoyOptions {
        count,
        min_size: 16,
        max_size: 256,
        ..DecoyOptions::default()
    }
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn planning_and_dry_run_write_nothing() {
    let dir = TempDir::new().unwrap();
    let plan = decoy::plan_decoy(dir.path(), &small_opts(5)).unwrap();
    assert_eq!(plan.files.len(), 5);
    assert!(entries(dir.path()).is_empty(), "planning must not write");
    assert!(
        plan.manifest_path.parent() == dir.path().parent(),
        "the default manifest lives beside the directory, not inside it"
    );

    // Writing without confirmation is refused by the core, not just the CLI.
    let err = decoy::write_decoy(&plan, false).unwrap_err();
    assert!(matches!(err, FileError::DecoyNotConfirmed), "got {err:?}");
    assert!(entries(dir.path()).is_empty());
    assert!(!plan.manifest_path.exists());
}

#[test]
fn written_set_matches_the_manifest_exactly() {
    let dir = TempDir::new().unwrap();
    let plan = decoy::plan_decoy(dir.path(), &small_opts(6)).unwrap();
    let report = decoy::write_decoy(&plan, true).unwrap();
    assert_eq!(report.plan.files.len(), 6);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);

    // Exactly the planned files, nothing else.
    let mut planned: Vec<String> = plan.files.iter().map(|f| f.name.clone()).collect();
    planned.sort();
    assert_eq!(entries(dir.path()), planned);

    // Each file has the planned size and the planned digest.
    let manifest = fs::read_to_string(&plan.manifest_path).unwrap();
    let mut lines = manifest.lines();
    assert_eq!(lines.next(), Some(decoy::MANIFEST_MAGIC));
    assert!(
        manifest.contains("obfuscation only"),
        "the manifest must say what this is"
    );
    for (i, file) in plan.files.iter().enumerate() {
        let path = dir.path().join(&file.name);
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), file.size, "{}", file.name);
        let line = format!("file {} {} {}", file.size, report.digests[i], file.name);
        assert!(manifest.contains(&line), "manifest is missing {line}");
    }
    assert!(manifest.contains(&format!("count {}", plan.files.len())));
    assert!(manifest.contains(&format!("total-bytes {}", plan.total_bytes)));
}

#[test]
fn filler_contains_none_of_the_seed_material() {
    const SENTINEL: &str = "SEED-SENTINEL-1f4b2c-do-not-leak";
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("target-name-must-not-leak.enc");
    fs::write(&target, format!("{SENTINEL}:placeholder ciphertext")).unwrap();

    let plan = decoy::plan_decoy(dir.path(), &small_opts(8)).unwrap();
    let report = decoy::write_decoy(&plan, true).unwrap();

    let root_path = dir.path().to_string_lossy().into_owned();
    let target_name = "target-name-must-not-leak.enc";
    for file in &plan.files {
        let bytes = fs::read(dir.path().join(&file.name)).unwrap();
        assert_eq!(bytes.len() as u64, file.size);
        for needle in [
            SENTINEL.as_bytes(),
            target_name.as_bytes(),
            root_path.as_bytes(),
        ] {
            assert!(
                !contains(&bytes, needle),
                "filler {} contains seed material {:?}",
                file.name,
                String::from_utf8_lossy(needle)
            );
        }
    }
    // The manifest names the directory but neither the target nor its contents.
    let manifest = fs::read_to_string(&plan.manifest_path).unwrap();
    assert!(!manifest.contains(SENTINEL));
    assert!(!manifest.contains(target_name));
    assert!(!manifest.contains(&root_path));
    assert_eq!(report.digests.len(), plan.files.len());
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn generated_files_are_never_overwritten() {
    let dir = TempDir::new().unwrap();
    let mut e1 = Counter(0);
    let plan1 = decoy::plan_decoy_with(dir.path(), &small_opts(4), &mut e1).unwrap();
    decoy::write_decoy(&plan1, true).unwrap();
    let after_first = entries(dir.path());
    assert_eq!(after_first.len(), 4);

    // A fresh counter reproduces the same names, so this plan collides.
    let mut e2 = Counter(0);
    let plan2 = decoy::plan_decoy_with(dir.path(), &small_opts(4), &mut e2).unwrap();
    assert_eq!(
        plan1.files.iter().map(|f| &f.name).collect::<Vec<_>>(),
        plan2.files.iter().map(|f| &f.name).collect::<Vec<_>>(),
        "the deterministic source must reproduce the names"
    );
    let err = decoy::write_decoy(&plan2, true).unwrap_err();
    assert!(matches!(err, FileError::DecoyExists(_)), "got {err:?}");
    assert_eq!(entries(dir.path()), after_first, "nothing may change");
    for f in &plan1.files {
        assert_eq!(
            fs::metadata(dir.path().join(&f.name)).unwrap().len(),
            f.size,
            "an existing file was modified"
        );
    }
}

#[test]
fn an_existing_manifest_is_refused_unless_replacing_is_explicit() {
    let dir = TempDir::new().unwrap();
    let plan = decoy::plan_decoy(dir.path(), &small_opts(2)).unwrap();
    decoy::write_decoy(&plan, true).unwrap();

    let mut again = decoy::plan_decoy(dir.path(), &small_opts(2)).unwrap();
    // Different names (real CSPRNG), so only the manifest collides.
    let err = decoy::write_decoy(&again, true).unwrap_err();
    assert!(matches!(err, FileError::OutputExists(_)), "got {err:?}");

    again.force_manifest = true;
    let report = decoy::write_decoy(&again, true).unwrap();
    assert_eq!(report.plan.files.len(), 2);
    // Both sets now exist; the new manifest describes only the new one.
    let manifest = fs::read_to_string(&again.manifest_path).unwrap();
    for f in &again.files {
        assert!(manifest.contains(&f.name));
    }
}

#[test]
fn a_manifest_inside_the_decoy_directory_is_disclosed() {
    let dir = TempDir::new().unwrap();
    let mut opts = small_opts(2);
    opts.manifest = Some(dir.path().join("decoy-manifest.txt"));
    let plan = decoy::plan_decoy(dir.path(), &opts).unwrap();
    let report = decoy::write_decoy(&plan, true).unwrap();
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("inside the decoy directory"));
}

#[test]
fn limits_and_invalid_roots_are_refused() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("a-file");
    fs::write(&target, b"x").unwrap();
    let err = decoy::plan_decoy(&target, &small_opts(1)).unwrap_err();
    assert!(
        matches!(err, FileError::DecoyRootNotDirectory(_)),
        "got {err:?}"
    );

    let missing = dir.path().join("nope");
    let err = decoy::plan_decoy(&missing, &small_opts(1)).unwrap_err();
    assert!(matches!(err, FileError::Io(_)), "got {err:?}");

    let zero = DecoyOptions {
        count: 0,
        ..small_opts(1)
    };
    let err = decoy::plan_decoy(dir.path(), &zero).unwrap_err();
    assert!(matches!(err, FileError::DecoyLimit { .. }), "got {err:?}");
}

#[test]
fn unicode_roots_work_and_removal_deletes_exactly_the_set() {
    let dir = TempDir::new().unwrap();
    let root: PathBuf = dir.path().join("répertoire — leurre");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("keep-me.txt"), b"not a decoy").unwrap();

    let plan = decoy::plan_decoy(&root, &small_opts(3)).unwrap();
    decoy::write_decoy(&plan, true).unwrap();
    assert_eq!(entries(&root).len(), 4);

    let removed = decoy::remove_decoy(&plan.manifest_path).unwrap();
    assert_eq!(removed.len(), 4, "three files plus the manifest");
    assert_eq!(
        entries(&root),
        vec!["keep-me.txt".to_string()],
        "only the generated files may be removed"
    );
    assert!(!plan.manifest_path.exists());
}

#[test]
fn a_hostile_manifest_cannot_delete_outside_its_directory() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"must survive").unwrap();

    let manifest = dir.path().join("evil.decoy-manifest");
    fs::write(
        &manifest,
        format!(
            "{}\nroot root\nfile 11 00 ../victim.txt\n",
            decoy::MANIFEST_MAGIC
        ),
    )
    .unwrap();
    let removed = decoy::remove_decoy(&manifest).unwrap();
    assert_eq!(
        removed,
        vec![manifest.clone()],
        "only the manifest itself may be removed"
    );
    assert!(
        victim.exists(),
        "a traversal in the manifest must be ignored"
    );
}
