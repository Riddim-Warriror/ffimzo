//! Non-Linux safety guards, NOT a working deletion backend. Deliberately fail
//! closed until handle-relative traversal, mount and hard-link checks are
//! implemented/validated for the OS. Shared policy/overwrite/JSONL are portable.
use super::*;

pub(super) struct Root;

impl Root {
    pub fn open(path: &Path) -> Result<Self> {
        guard_ancestors(path)?;
        Ok(Self)
    }

    pub fn inspect(&self, path: &Path, _overwrite: bool) -> Result<Entry> {
        guard_ancestors(path)?;
        bail!("deletion planning unavailable on this OS: hard-link, mount and handle-relative safety not verified; no changes made")
    }

    pub fn children(&self, _entry: &Entry) -> Result<Vec<PathBuf>> {
        bail!("directory traversal unavailable on this OS")
    }

    pub fn delete(&self, _entry: &Entry, _opts: &Options, _progress: &mut Progress) -> Result<()> {
        bail!("destructive backend unavailable on this OS; no changes made")
    }
}

fn guard_ancestors(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if metadata.file_type().is_symlink() {
            bail!("symlink ancestor refused");
        }
        #[cfg(windows)]
        windows_guard(ancestor, &metadata)?;
    }
    Ok(())
}

/// Windows-only reparse/system-path guard. UNBUILT AND UNTESTED on the Linux
/// host. Reject ALL FILE_ATTRIBUTE_REPARSE_POINT objects, not just symlinks:
/// junctions, volume mount points and cloud placeholders must not be traversed.
/// No FSCTL_* / Sanitize command is issued. Those are device-level operations,
/// not file overwrites, and need a separately authorised Windows test host.
#[cfg(windows)]
fn windows_guard(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("Windows reparse point refused (junction/mount/link/cloud placeholder)");
    }
    let text = path.to_string_lossy().to_ascii_lowercase();
    if text.starts_with("\\\\") || text.starts_with("\\??\\") {
        bail!("UNC/network/device namespace refused");
    }
    for component in path.components() {
        let part = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        if [
            "windows",
            "program files",
            "program files (x86)",
            "programdata",
            "system volume information",
            "$recycle.bin",
        ]
        .contains(&part.as_str())
        {
            bail!("Windows system directory refused");
        }
    }
    Ok(())
}
