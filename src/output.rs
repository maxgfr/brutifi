//! Write new files without replacing a pre-existing directory entry.

use std::fs::{self, File};
use std::io;
use std::path::Path;

#[cfg(unix)]
use std::ffi::CString;

use tempfile::NamedTempFile;

fn conflict() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Destination already exists. Choose a new file name.",
    )
}

/// Return the desktop user to own an elevated write, if one can be identified.
///
/// The GUI relaunches with the user's HOME/USER/LOGNAME preserved. SUDO_USER is
/// also considered for a direct sudo launch. If no non-root user is available,
/// the file remains owned by root rather than guessing an owner.
#[cfg(unix)]
fn elevated_owner() -> Option<(u32, u32)> {
    // SAFETY: geteuid has no preconditions and simply returns the effective UID.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }

    let username = ["SUDO_USER", "USER", "LOGNAME"]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .find(|name| !name.is_empty() && name.as_str() != "root")?;
    let username = CString::new(username).ok()?;

    // SAFETY: getpwnam is called with a valid NUL-terminated string. The UID and
    // GID are copied immediately; the pointed-to passwd storage is not retained.
    unsafe {
        let passwd = libc::getpwnam(username.as_ptr());
        if passwd.is_null() {
            None
        } else {
            Some(((*passwd).pw_uid, (*passwd).pw_gid))
        }
    }
}

/// Stage writes beside the destination. Never follow a destination symlink.
///
/// Files stay private (0600). When the GUI performs an elevated capture, the
/// staged file is assigned to the original desktop user before it is committed,
/// so the subsequent unprivileged relaunch can read it.
pub struct NewOutput<'a> {
    destination: &'a Path,
    staged: NamedTempFile,
}

impl<'a> NewOutput<'a> {
    pub fn new(destination: &'a Path) -> io::Result<Self> {
        match fs::symlink_metadata(destination) {
            Ok(_) => return Err(conflict()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let parent = destination.parent().filter(|p| !p.as_os_str().is_empty());
        Ok(Self {
            destination,
            staged: NamedTempFile::new_in(parent.unwrap_or(Path::new(".")))?,
        })
    }

    pub fn path(&self) -> &Path {
        self.staged.path()
    }

    pub fn commit(self) -> io::Result<()> {
        #[cfg(unix)]
        if let Some((uid, gid)) = elevated_owner() {
            std::os::unix::fs::fchown(self.staged.as_file(), Some(uid), Some(gid))?;
        }

        // A second writer may have created the destination after the initial check.
        self.staged
            .persist_noclobber(self.destination)
            .map_err(|e| {
                if e.error.kind() == io::ErrorKind::AlreadyExists {
                    conflict()
                } else {
                    e.error
                }
            })?;
        Ok(())
    }

    pub fn copy_from(source: &Path, destination: &'a Path) -> io::Result<()> {
        let mut output = Self::new(destination)?;
        io::copy(&mut File::open(source)?, output.staged.as_file_mut())?;
        output.commit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn existing_files_and_dangling_links_are_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("original");
        fs::write(&dest, b"keep").unwrap();
        assert!(NewOutput::copy_from(&dest, &dest).is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"keep");
        let link = dir.path().join("link");
        let missing = dir.path().join("missing");
        symlink(&missing, &link).unwrap();
        assert!(NewOutput::copy_from(&dest, &link).is_err());
        assert_eq!(fs::read_link(link).unwrap(), missing);
        assert!(!missing.exists());
    }

    #[test]
    fn concurrent_creation_wins_and_staging_file_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out");
        let output = NewOutput::new(&dest).unwrap();
        fs::write(output.path(), b"staged").unwrap();
        fs::write(&dest, b"keep").unwrap();
        assert_eq!(
            output.commit().unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(dest).unwrap(), b"keep");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_copy_leaves_no_file_and_success_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let dest = dir.path().join("out");
        assert!(NewOutput::copy_from(&source, &dest).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        fs::write(&source, b"sample").unwrap();
        NewOutput::copy_from(&source, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"sample");
        assert_eq!(fs::metadata(dest).unwrap().permissions().mode() & 0o077, 0);
    }
}
