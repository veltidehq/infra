//! The identity of this Machine: one file that only root can read, written in one step, by one Agent at a time.

use std::fmt;
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, ErrorKind, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::link::{Address, sha_256};
use crate::proof::Fingerprint;
use crate::service::{START_COMMAND, STOP_COMMAND};

pub const FORMAT_VERSION: u32 = 1;
const FILE: &str = "identity.json";
const NEW_FILE: &str = "identity.json.new";
/// More than an identity needs. NOTE: Btrfs and ZFS write to a new place, so a disk that fills up later can still fail.
const RESERVED: usize = 16 * 1024;

/// NOTE: no `Debug`, so that no message can have the private key.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub format_version: u32,
    pub address: String,
    pub machine_id: String,
    /// PKCS#8 in PEM. Both certificates are PEM too.
    pub private_key: String,
    pub certificate: String,
    pub certificate_authority: String,
}

/// The parts of an identity that a connection needs.
pub struct OwnIdentity {
    pub address: Address,
    pub certificate: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
    pub authority: Fingerprint,
}

impl Identity {
    /// `None` when a part is not readable, or when the certificate is not for the key.
    pub fn open(&self) -> Option<OwnIdentity> {
        let certificate = |pem: &str| CertificateDer::from_pem_slice(pem.as_bytes()).ok();
        let own = certificate(&self.certificate)?;
        let key = || PrivateKeyDer::from_pem_slice(self.private_key.as_bytes()).ok();
        // This compares the public keys.
        CertifiedKey::from_der(vec![own.clone()], key()?, &default_provider()).ok()?;
        Uuid::parse_str(&self.machine_id).ok()?;
        Some(OwnIdentity {
            address: Address::read(&self.address)?,
            certificate: own,
            private_key: key()?,
            authority: sha_256(&certificate(&self.certificate_authority)?),
        })
    }

    /// NOTE: `None` without a cause, because the error of the library can have a part of the text.
    fn read(text: &[u8]) -> Option<Self> {
        let identity: Self = infra_protocol::read(text)?;
        let is_good = identity.format_version == FORMAT_VERSION && identity.open().is_some();
        is_good.then_some(identity)
    }
}

#[derive(Debug)]
pub enum Error {
    /// The file that exists.
    JoinedBefore(PathBuf),
    /// Another `join`, or an Agent that runs. With the folder that it uses.
    OtherJoin(PathBuf),
    NotReadable(PathBuf, io::Error),
    NoIdentity(PathBuf),
    NotWritable(PathBuf, io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JoinedBefore(file) => write!(
                formatter,
                "This Machine joined Infra before. Its identity is {0}. This command starts the Agent: {START_COMMAND}\nTo join again, for example after somebody revoked the Agent, stop it with {STOP_COMMAND}, delete {0} and run this join again.",
                file.display()
            ),
            Self::OtherJoin(folder) => write!(
                formatter,
                "Another infra-agent runs on this Machine now and uses {}. This command stops the Agent: {STOP_COMMAND}",
                folder.display()
            ),
            Self::NotReadable(file, cause) => write!(
                formatter,
                "The Agent cannot read {}: {cause}. It needs root and a Machine that joined Infra.",
                file.display()
            ),
            Self::NoIdentity(file) => write!(
                formatter,
                "The Agent cannot use {}. It is no identity that this version knows.",
                file.display()
            ),
            Self::NotWritable(path, cause) => write!(
                formatter,
                "The Agent cannot write {}: {cause}. Only root can write there.",
                path.display()
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The folder of the Agent, which no other `join` or `run` can open until this goes away.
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
        let folder = Self::locked(path, not_writable)?;
        let file = path.join(FILE);
        // Not `exists`, which follows a link and says nothing about a failure.
        match std::fs::symlink_metadata(&file) {
            Ok(_) => return Err(Error::JoinedBefore(file)),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(Error::NotWritable(file, error)),
        }
        let permissions = Permissions::from_mode(0o700);
        let changed = folder.lock.set_permissions(permissions);
        changed.map_err(not_writable)?;
        Ok(folder)
    }

    /// For an Agent that joined. It changes nothing.
    pub fn open_joined(path: &Path) -> Result<(Self, Identity), Error> {
        let file = path.join(FILE);
        let not_readable = |cause| Error::NotReadable(file.clone(), cause);
        let folder = Self::locked(path, not_readable)?;
        let text = std::fs::read(&file).map_err(not_readable)?;
        let identity = Identity::read(&text).ok_or(Error::NoIdentity(file))?;
        Ok((folder, identity))
    }

    fn locked(path: &Path, failed: impl Fn(io::Error) -> Error) -> Result<Self, Error> {
        let lock = File::open(path).map_err(&failed)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Error::OtherJoin(path.to_owned()),
            TryLockError::Error(error) => failed(error),
        })?;
        let path = path.to_owned();
        Ok(Self { path, lock })
    }

    /// Replaces the identity in one step. NOTE: when this fails, the file has the old identity or the new one.
    pub fn replace(&self, identity: &Identity) -> Result<(), Error> {
        let file = self.path.join(FILE);
        let written = self.new_file()?.put(identity, &file);
        written
            .and_then(|()| self.lock.sync_all())
            .map_err(|error| Error::NotWritable(file, error))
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

/// NOTE: a program that starts in this moment has a copy of the open folder until it runs. Without this, the copy keeps the lock.
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

/// The file before it has its name. Without `save` or `replace`, it goes away.
pub struct NewFile<'a> {
    folder: &'a Folder,
    path: PathBuf,
    file: File,
}

impl NewFile<'_> {
    /// After a power failure, the file is there with all of its content, or it is not there.
    pub fn save(self, identity: &Identity) -> Result<(), Error> {
        let file = self.folder.path.join(FILE);
        let folder = self.folder;
        let written = self.put(identity, &file).and_then(|()| {
            let synced = folder.lock.sync_all();
            // A failed join leaves no identity, or the next one says that this Machine joined before.
            synced.inspect_err(|_| drop(std::fs::remove_file(&file)))
        });
        written.map_err(|error| Error::NotWritable(file, error))
    }

    /// Writes the identity and gives the file its name. The folder is not on the disk yet.
    fn put(mut self, identity: &Identity, file: &Path) -> io::Result<()> {
        let text = serde_json::to_vec_pretty(identity)?;
        self.file.rewind()?;
        self.file.write_all(&text)?;
        self.file.set_len(text.len() as u64)?;
        self.file.sync_all()?;
        std::fs::rename(&self.path, file)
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
