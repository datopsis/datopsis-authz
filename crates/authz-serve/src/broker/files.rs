//! Linux directory-descriptor anchored publication; no shell or secret arguments.
use anyhow::{Result, ensure};
use std::{
    ffi::CString,
    fs::{File, OpenOptions, Permissions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};
// Linux AArch64 overrides the generic glibc fcntl values. Keep both ABIs
// explicit; substituting the x86 flags on arm64 can follow a symlink.
#[cfg(target_arch = "x86_64")]
const NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const NOFOLLOW: i32 = 0o100000;
#[cfg(target_arch = "x86_64")]
const DIRECTORY: i32 = 0o200000;
#[cfg(target_arch = "aarch64")]
const DIRECTORY: i32 = 0o40000;
const NONBLOCK: i32 = 0o4000;
const TMPFILE: i32 = 0o20000000 | DIRECTORY;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("token broker requires a reviewed Linux x86_64 or aarch64 ABI");
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn geteuid() -> u32;
    fn linkat(
        oldfd: i32,
        old: *const std::ffi::c_char,
        newfd: i32,
        new: *const std::ffi::c_char,
        flags: i32,
    ) -> i32;
}
pub fn harden() -> Result<()> {
    // PR_SET_DUMPABLE=0 also prevents same-UID process memory inspection.
    ensure!(
        unsafe { prctl(4, 0usize, 0usize, 0usize, 0usize) } == 0,
        "process hardening"
    );
    Ok(())
}
fn uid() -> u32 {
    unsafe { geteuid() }
}
fn owned(meta: &std::fs::Metadata, mode: u32) -> Result<()> {
    ensure!(
        meta.uid() == uid() && meta.mode() & 0o7777 == mode,
        "unsafe file permissions"
    );
    Ok(())
}
fn directory(path: &Path) -> Result<File> {
    ensure!(path.is_absolute(), "absolute directory required");
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY | NOFOLLOW)
        .open("/")?;
    for component in path.components() {
        match component {
            Component::RootDir => (),
            Component::Normal(name) => {
                dir = OpenOptions::new()
                    .read(true)
                    .custom_flags(DIRECTORY | NOFOLLOW)
                    .open(PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name))?;
            }
            _ => anyhow::bail!("unsafe directory component"),
        }
    }
    Ok(dir)
}
pub fn secret(path: &str) -> Result<String> {
    let p = Path::new(path);
    let dir = directory(
        p.parent()
            .ok_or_else(|| anyhow::anyhow!("secret directory"))?,
    )?;
    owned(&dir.metadata()?, 0o700)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(
            PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(
                p.file_name()
                    .ok_or_else(|| anyhow::anyhow!("secret name"))?,
            ),
        )?;
    let m = file.metadata()?;
    owned(&m, 0o400)?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.len() > 0 && m.len() <= 65536,
        "unsafe secret"
    );
    let mut value = String::new();
    file.take(65537).read_to_string(&mut value)?;
    let value = value.trim().to_owned();
    ensure!(
        !value.is_empty() && !value.contains(['\n', '\r', '\0']),
        "malformed secret"
    );
    Ok(value)
}
pub struct Output {
    dir: File,
    _lock: File,
}
impl Output {
    pub fn open(path: &Path) -> Result<Self> {
        let dir = directory(path)?;
        let meta = dir.metadata()?;
        owned(&meta, 0o700)?;
        // Match the opened directory's device to a tmpfs mount. /proc is a
        // trusted kernel interface; no configuration boolean asserts tmpfs.
        let tmpfs = std::fs::read_to_string("/proc/self/mountinfo")?
            .lines()
            .any(|line| {
                let Some((left, right)) = line.split_once(" - ") else {
                    return false;
                };
                let fields: Vec<_> = left.split_whitespace().collect();
                right.split_whitespace().next() == Some("tmpfs")
                    && fields
                        .get(4)
                        .is_some_and(|p| std::fs::metadata(p).is_ok_and(|m| m.dev() == meta.dev()))
            });
        ensure!(tmpfs, "token output requires tmpfs");
        let base = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(NOFOLLOW)
            .open(base.join(".broker.lock"))?;
        let m = lock.metadata()?;
        owned(&m, 0o600)?;
        ensure!(m.is_file() && m.nlink() == 1, "unsafe lock");
        ensure!(
            unsafe { flock(lock.as_raw_fd(), 2 | 4) } == 0,
            "another writer"
        );
        let output = Self { dir, _lock: lock };
        output.remove()?;
        Ok(output)
    }
    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.dir.as_raw_fd())).join(name)
    }
    fn validate_target(&self) -> Result<()> {
        match std::fs::symlink_metadata(self.path("catalog.jwt")) {
            Ok(m) => {
                owned(&m, 0o400)?;
                ensure!(m.is_file() && m.nlink() == 1, "unsafe target");
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
    pub fn remove(&self) -> Result<()> {
        self.validate_target()?;
        match std::fs::remove_file(self.path("catalog.jwt")) {
            Ok(()) => self.dir.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
    pub fn prepare(&self, token: &str) -> Result<Pending> {
        let mut random = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let name = format!(".token-{:032x}", u128::from_ne_bytes(random));
        let path = self.path(&name);
        // A named temporary in this directory would already be readable by the
        // same-UID engine through its read-only mount, before audit/revalidation.
        // O_TMPFILE keeps the candidate unlinked until publication is authorized.
        let mut file = OpenOptions::new()
            .write(true)
            .mode(0o600)
            .custom_flags(TMPFILE)
            .open(self.path("."))?;
        file.write_all(token.as_bytes())?;
        file.set_permissions(Permissions::from_mode(0o400))?;
        file.sync_all()?;
        Ok(Pending {
            file,
            path,
            linked: false,
        })
    }
    pub fn publish(&self, mut pending: Pending) -> Result<()> {
        self.validate_target()?;
        let source = CString::new(format!("/proc/self/fd/{}", pending.file.as_raw_fd()))?;
        let basename = CString::new(
            pending
                .path
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("temporary name"))?
                .as_encoded_bytes(),
        )?;
        // AT_FDCWD + AT_SYMLINK_FOLLOW links this process's anonymous inode;
        // unlike AT_EMPTY_PATH this needs no CAP_DAC_READ_SEARCH capability.
        let result = unsafe {
            linkat(
                -100,
                source.as_ptr(),
                self.dir.as_raw_fd(),
                basename.as_ptr(),
                0x400,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        pending.linked = true;
        std::fs::rename(&pending.path, self.path("catalog.jwt"))?;
        self.dir.sync_all()?;
        Ok(())
    }
}
pub struct Pending {
    file: File,
    path: PathBuf,
    linked: bool,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if self.linked {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if self.remove().is_err() {
            eprintln!("broker_cleanup_failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn d09_candidate_is_invisible_to_directory_readers_until_publication() {
        let mut random = [0u8; 16];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut random)
            .unwrap();
        let path = PathBuf::from(format!(
            "/dev/shm/d09-unit-{:032x}",
            u128::from_ne_bytes(random)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        {
            let output = Output::open(&path).unwrap();
            let pending = output.prepare("SECRET-CANDIDATE").unwrap();
            assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1); // writer lock only
            assert!(!path.join("catalog.jwt").exists());
            output.publish(pending).unwrap();
            assert_eq!(
                std::fs::read_to_string(path.join("catalog.jwt")).unwrap(),
                "SECRET-CANDIDATE"
            );
            assert!(Output::open(&path).is_err());
            assert!(path.join("catalog.jwt").exists());
        }
        assert!(!path.join("catalog.jwt").exists());
        std::fs::remove_file(path.join(".broker.lock")).unwrap();
        std::fs::remove_dir(path).unwrap();
    }
}
