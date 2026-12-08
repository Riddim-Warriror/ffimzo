//! Linux descriptor-relative backend. Requires openat2 (Linux >= 5.6), no
//! weaker fallback. NO_XDEV also rejects same-device bind mounts below root.
use super::*;
use rustix::fd::OwnedFd;
use rustix::fs::{self as sys, AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags};
use std::os::unix::ffi::OsStrExt;

pub(super) struct Root {
    fd: OwnedFd,
    path: PathBuf,
}

impl Root {
    pub fn open(path: &Path) -> Result<Self> {
        let fd = sys::openat2(
            sys::CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOATIME,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .context("opening allowed root without links (openat2 required)")?;
        Ok(Self {
            fd,
            path: path.into(),
        })
    }

    fn open_relative(&self, relative: &Path, flags: OFlags) -> Result<OwnedFd> {
        // Dry-run must not update directory atime. NOATIME requires ownership
        // or CAP_FOWNER; fail closed instead of falling back to atime writes.
        let flags = if flags.contains(OFlags::DIRECTORY) {
            flags | OFlags::NOATIME
        } else {
            flags
        };
        // openat2 rejects NONBLOCK with O_PATH (unlike openat's ignored bits).
        let flags = if flags.contains(OFlags::PATH) {
            flags
        } else {
            flags | OFlags::NONBLOCK
        };
        sys::openat2(
            &self.fd,
            if relative.as_os_str().is_empty() {
                Path::new(".")
            } else {
                relative
            },
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_MAGICLINKS
                | ResolveFlags::NO_XDEV,
        )
        .context("safe open refused (link, mount boundary, permission or I/O error)")
    }

    pub fn inspect(&self, path: &Path, overwrite: bool) -> Result<Entry> {
        let relative = path.strip_prefix(&self.path)?.to_path_buf();
        let fd = self.open_relative(&relative, OFlags::PATH)?;
        let meta = sys::fstat(&fd)?;
        let kind = FileType::from_raw_mode(meta.st_mode);
        if kind == FileType::Symlink {
            bail!("symlink refused; never followed");
        }
        if !matches!(kind, FileType::RegularFile | FileType::Directory) {
            bail!("special file/device/socket/FIFO refused");
        }
        if kind == FileType::RegularFile && meta.st_nlink != 1 {
            bail!("hard link refused: overwriting one name affects other names and does not erase them");
        }
        let (filesystem, _) = filesystem_policy(sys::fstatfs(&fd)?.f_type as u64, overwrite)?;
        let entry = Entry {
            path: path.into(),
            relative,
            size: if kind == FileType::Directory {
                0
            } else {
                u64::try_from(meta.st_size)?
            },
            directory: kind == FileType::Directory,
            identity: (meta.st_dev, meta.st_ino),
            filesystem: filesystem.into(),
            media: detect_media(meta.st_dev),
        };
        // Preflight the current access/lock state even in dry-run. Opening
        // without TRUNC/CREATE and taking/releasing an advisory lock writes no
        // file contents. Execution repeats these checks; this is not a promise
        // that permissions, locks or names will remain unchanged later.
        let flags = if entry.directory {
            OFlags::RDONLY | OFlags::DIRECTORY
        } else if overwrite {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        let checked = self.open_relative(&entry.relative, flags)?;
        same(&sys::fstat(&checked)?, &entry, true)?;
        sys::flock(&checked, FlockOperation::NonBlockingLockExclusive)
            .context("file/directory is locked (advisory flock)")?;
        let parent = self.open_relative(
            entry.relative.parent().context("no parent")?,
            OFlags::RDONLY | OFlags::DIRECTORY,
        )?;
        sys::accessat(
            &parent,
            ".",
            sys::Access::WRITE_OK | sys::Access::EXEC_OK,
            AtFlags::EACCESS,
        )
        .context("parent directory permissions deny deletion")?;
        Ok(entry)
    }

    pub fn children(&self, entry: &Entry) -> Result<Vec<PathBuf>> {
        let fd = self.open_relative(&entry.relative, OFlags::RDONLY | OFlags::DIRECTORY)?;
        same(&sys::fstat(&fd)?, entry, false)?;
        let mut children = Vec::new();
        for item in sys::Dir::read_from(&fd)? {
            let item = item?;
            let name = item.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            children.push(entry.path.join(std::ffi::OsStr::from_bytes(name)));
        }
        children.sort();
        Ok(children)
    }

    pub fn delete(&self, entry: &Entry, opts: &Options, progress: &mut Progress) -> Result<()> {
        check_path(&entry.path, &self.path, &opts.deny)?;
        // Reopen relative to the root, never resolve the user's full path for a
        // destructive operation. Pin the parent through final unlinkat.
        let parent = self.open_relative(
            entry.relative.parent().context("no parent")?,
            OFlags::RDONLY | OFlags::DIRECTORY,
        )?;
        let name = entry.relative.file_name().context("no basename")?;
        let flags = if entry.directory {
            OFlags::RDONLY | OFlags::DIRECTORY
        } else if opts.overwrite {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        let fd = sys::openat2(
            &parent,
            name,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH
                | ResolveFlags::NO_SYMLINKS
                | ResolveFlags::NO_MAGICLINKS
                | ResolveFlags::NO_XDEV,
        )?;
        same(&sys::fstat(&fd)?, entry, true)?;
        filesystem_policy(sys::fstatfs(&fd)?.f_type as u64, opts.overwrite)?;
        sys::flock(&fd, FlockOperation::NonBlockingLockExclusive)
            .context("file/directory is locked (advisory flock)")?;
        let mut file = File::from(fd);
        if opts.overwrite && !entry.directory {
            overwrite(&mut file, entry.size, opts, progress)?;
        }
        // Check the name is still the inspected object. unlinkat never follows
        // links; an adversarial rename AFTER this check remains outside the
        // threat model, as do concurrent new hardlinks and uncooperative writers.
        same(
            &sys::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?,
            entry,
            false,
        )?;
        sys::unlinkat(
            &parent,
            name,
            if entry.directory {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            },
        )?;
        progress.unlinked = true;
        sys::fsync(&parent).context("unlink succeeded but parent directory sync failed")?;
        Ok(())
    }
}

fn same(meta: &sys::Stat, entry: &Entry, check_size: bool) -> Result<()> {
    let kind = FileType::from_raw_mode(meta.st_mode);
    let wanted = if entry.directory {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    if (meta.st_dev, meta.st_ino) != entry.identity || kind != wanted {
        bail!("target identity/type changed since preflight");
    }
    if !entry.directory && (meta.st_nlink != 1 || (check_size && meta.st_size as u64 != entry.size))
    {
        bail!("file link count/size changed since preflight");
    }
    Ok(())
}

// Fail closed on every unrecognised filesystem, including network/FUSE and
// overlay. This is deliberately a narrow allow-list, not an exhaustive detector.
fn filesystem_policy(magic: u64, overwrite: bool) -> Result<(&'static str, bool)> {
    let (name, logical_overwrite) = match magic {
        0xef53 => ("ext2/ext3/ext4", true),
        0x58465342 => ("xfs", true),
        0x9123683e => ("btrfs (copy-on-write)", false),
        0x01021994 => ("tmpfs (memory/swap)", false),
        _ => bail!("network/FUSE/unknown filesystem refused (type 0x{magic:x})"),
    };
    if overwrite && !logical_overwrite {
        bail!("overwrite refused on {name}; normal deletion remains available");
    }
    Ok((name, logical_overwrite))
}

fn detect_media(dev: u64) -> String {
    let device = PathBuf::from(format!(
        "/sys/dev/block/{}:{}",
        sys::major(dev),
        sys::minor(dev)
    ));
    let Ok(mut physical) = fs::canonicalize(device) else {
        return "unknown: no sysfs block device".into();
    };
    // A partition's queue belongs to its containing disk. This resolves to
    // /sys/block/<dev>/queue/rotational (sysfs canonical paths use /devices).
    if physical.join("partition").exists() {
        physical.pop();
    }
    // Do not misclassify dm/md stacks using a virtual queue's optimistic value.
    if physical.components().any(|c| c.as_os_str() == "virtual") {
        return "unknown: virtual/stacked device".into();
    }
    match fs::read_to_string(physical.join("queue/rotational"))
        .as_deref()
        .map(str::trim)
    {
        Ok("1") => "rotational (HDD hint only; snapshots/remapping still possible)",
        Ok("0") => "non-rotational (SSD/flash: overwrite is NOT sanitisation)",
        _ => "unknown: rotational property unavailable",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_mount_boundary_is_refused_without_opening_contents() {
        // Read-only syscall probe, bypassing public root policy solely to
        // exercise NO_XDEV on the host's existing /proc mount. No files changed.
        let root = Root {
            fd: File::open("/").unwrap().into(),
            path: PathBuf::from("/"),
        };
        let error = root
            .open_relative(Path::new("proc"), OFlags::PATH)
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::XDEV)
        );
    }

    #[test]
    fn network_fuse_unknown_and_cow_policy() {
        for magic in [0x6969, 0xff534d42, 0x65735546, 0x794c7630, 0] {
            assert!(filesystem_policy(magic, false).is_err());
        }
        for magic in [0x9123683e, 0x01021994] {
            assert!(filesystem_policy(magic, true).is_err());
            assert!(filesystem_policy(magic, false).is_ok());
        }
        assert!(filesystem_policy(0xef53, true).is_ok());
    }
}
