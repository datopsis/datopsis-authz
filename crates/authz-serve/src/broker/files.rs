//! Linux directory-descriptor anchored publication; no shell or secret arguments.
use anyhow::{Result, ensure};
use std::{
    fs::{File, OpenOptions, Permissions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};
const NOFOLLOW: i32 = 0x20000;
const DIRECTORY: i32 = 0x10000;
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn getuid() -> u32;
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
    unsafe { getuid() }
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
    let file = OpenOptions::new().read(true).custom_flags(NOFOLLOW).open(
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
                let Some((left, right)) = line.split_once(" - ") else { return false; };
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
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(NOFOLLOW)
            .open(&path)?;
        let pending = Pending { path };
        file.write_all(token.as_bytes())?;
        file.set_permissions(Permissions::from_mode(0o400))?;
        file.sync_all()?;
        Ok(pending)
    }
    pub fn publish(&self, pending: Pending) -> Result<()> {
        self.validate_target()?;
        std::fs::rename(&pending.path, self.path("catalog.jwt"))?;
        self.dir.sync_all()?;
        Ok(())
    }
}
pub struct Pending {
    path: PathBuf,
}
impl Drop for Pending {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if self.remove().is_err() {
            eprintln!("broker_cleanup_failed");
        }
    }
}
