//! The identity of this Machine: one file that only root can read, written in one step, by one `join` at a time.

use std::fmt;
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, ErrorKind, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

pub const FORMAT_VERSION: u32 = 1;
const FILE: &str = "identity.json";
const NEW_FILE: &str = "identity.json.new";
/// More than an identity needs. NOTE: Btrfs and ZFS write to a new place, so a disk that fills up later can still fail.
const RESERVED: usize = 16 * 1024;

/// NOTE: no `Debug`, so that no message can have the private key.
#[derive(Serialize)]
pub struct Identity {
    pub format_version: u32,
    pub address: String,
    pub machine_id: String,
    /// PKCS#8 in PEM. Both certificates are PEM too.
    pub private_key: String,
    pub certificate: String,
    pub certificate_authority: String,
}

#[derive(Debug)]
pub enum Error {
    /// The file that exists.
    JoinedBefore(PathBuf),
    OtherJoin,
    NotWritable(PathBuf, io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JoinedBefore(file) => write!(
                formatter,
                "This Machine joined Infra before. Its identity is {}.",
                file.display()
            ),
            Self::OtherJoin => {
                formatter.write_str("Another infra-agent join runs on this Machine now.")
            }
            Self::NotWritable(path, cause) => write!(
                formatter,
                "The Agent cannot write {}: {cause}. Only root can write there.",
                path.display()
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The folder of the Agent, which no other `join` can open until this goes away.
pub struct Folder {
    path: PathBuf,
    /// The folder itself has the lock, so no lock file stays behind.
    lock: File,
}

impl Folder {
    /// Makes the folder when it is not there. Refuses a Machine that has an identity.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let not_writable = |cause| Error::NotWritable(path.to_owned(), cause);
        match DirBuilder::new().mode(0o700).create(path) {
            Err(error) if error.kind() != ErrorKind::AlreadyExists => {
                return Err(not_writable(error));
            }
            _ => {}
        }
        let lock = File::open(path).map_err(not_writable)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Error::OtherJoin,
            TryLockError::Error(error) => not_writable(error),
        })?;
        let file = path.join(FILE);
        // Not `exists`, which follows a link and says nothing about a failure.
        match std::fs::symlink_metadata(&file) {
            Ok(_) => return Err(Error::JoinedBefore(file)),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(Error::NotWritable(file, error)),
        }
        lock.set_permissions(Permissions::from_mode(0o700))
            .map_err(not_writable)?;
        let path = path.to_owned();
        Ok(Self { path, lock })
    }

    /// Makes the file and takes its room before the Agent connects, so that a folder that nobody can write, or a full
    /// disk, uses no proof. It takes the place of the one that a killed `join` left.
    pub fn new_file(&self) -> Result<NewFile<'_>, Error> {
        let path = self.path.join(NEW_FILE);
        let removed = std::fs::remove_file(&path);
        let removed = removed.or_else(|error| match error.kind() {
            ErrorKind::NotFound => Ok(()),
            _ => Err(error),
        });
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let file = match removed.and_then(|()| options.open(&path)) {
            Ok(file) => file,
            Err(error) => return Err(Error::NotWritable(path, error)),
        };
        let folder = self;
        let mut new_file = NewFile { folder, path, file };
        let room = new_file.file.write_all(&[b' '; RESERVED]);
        room.and_then(|()| new_file.file.sync_all())
            .map_err(|error| Error::NotWritable(new_file.path.clone(), error))?;
        Ok(new_file)
    }
}

/// The file before it has its name. Without `save`, it goes away.
pub struct NewFile<'a> {
    folder: &'a Folder,
    path: PathBuf,
    file: File,
}

impl NewFile<'_> {
    /// After a power failure, the file is there with all of its content, or it is not there.
    pub fn save(mut self, identity: &Identity) -> Result<(), Error> {
        let file = self.folder.path.join(FILE);
        let written = serde_json::to_vec_pretty(identity)
            .map_err(io::Error::from)
            .and_then(|text| {
                self.file.rewind()?;
                self.file.write_all(&text)?;
                self.file.set_len(text.len() as u64)
            })
            .and_then(|()| self.file.sync_all())
            .and_then(|()| std::fs::rename(&self.path, &file))
            .and_then(|()| {
                let synced = self.folder.lock.sync_all();
                // A failed join leaves no identity, or the next one says that this Machine joined before.
                synced.inspect_err(|_| drop(std::fs::remove_file(&file)))
            });
        written.map_err(|error| Error::NotWritable(file, error))
    }
}

impl Drop for NewFile<'_> {
    fn drop(&mut self) {
        // After `save` it has another name. A file that stays is useless, and the next `join` replaces it.
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
pub mod tests;
