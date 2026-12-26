//! The master key of the install, and the only encryption of Infra: AES-256-GCM with this key. It has no table.

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

pub const KEY: &str = "INFRA_MASTER_KEY";
pub const KEY_FILE: &str = "INFRA_MASTER_KEY_FILE";
const KEY_LEN: usize = 32;

#[derive(Debug)]
pub enum Error {
    /// The name of the setting and what is wrong with it, never its value.
    Setting {
        name: &'static str,
        problem: &'static str,
    },
    Encryption,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setting { name, problem } => write!(formatter, "{name} {problem}"),
            Self::Encryption => formatter.write_str("the encryption failed"),
        }
    }
}

impl std::error::Error for Error {}

/// What an encrypted value is for. A value of one purpose does not open for another one.
#[derive(Clone, Copy)]
pub enum Purpose {
    /// The private key of the certificate authority of this Server.
    AuthorityKey,
}

impl Purpose {
    /// NOTE: a changed name makes each value of this purpose unreadable.
    const fn name(self) -> &'static str {
        match self {
            Self::AuthorityKey => "authority_key",
        }
    }
}

/// NOTE: no `Debug`, so that no log can have it.
pub struct MasterKey(RandomizedNonceKey);

impl MasterKey {
    /// A message names the setting and never its value or its path.
    pub fn read(setting: impl Fn(&str) -> Option<String>) -> Result<Self, Error> {
        let value = |name| setting(name).filter(|value| !value.trim().is_empty());
        let problem = |name, problem| Error::Setting { name, problem };
        let (name, text) = match (value(KEY), value(KEY_FILE)) {
            (Some(key), None) => (KEY, key.into_bytes()),
            (None, Some(file)) => {
                let text = std::fs::read(file)
                    .map_err(|_| problem(KEY_FILE, "names a file that Infra cannot read"))?;
                (KEY_FILE, text)
            }
            (None, None) => {
                return Err(problem(
                    KEY,
                    "is missing; it needs 32 random bytes in base64, or INFRA_MASTER_KEY_FILE the path of a file with them",
                ));
            }
            (Some(_), Some(_)) => {
                return Err(problem(
                    KEY,
                    "and INFRA_MASTER_KEY_FILE are both set; Infra needs only one of them",
                ));
            }
        };
        STANDARD
            .decode(text.trim_ascii())
            .ok()
            .filter(|bytes| bytes.len() == KEY_LEN)
            .and_then(|bytes| RandomizedNonceKey::new(&AES_256_GCM, &bytes).ok())
            .map(Self)
            .ok_or(problem(name, "does not have 32 bytes in base64"))
    }

    /// Gives the nonce, which is new each time, and then the encrypted value with its tag.
    /// `row` has the bytes that name the row of the value. Only the same bytes open it again.
    pub fn seal(&self, purpose: Purpose, row: &[u8], value: &[u8]) -> Result<Vec<u8>, Error> {
        let mut encrypted = value.to_vec();
        let nonce = self
            .0
            .seal_in_place_append_tag(place(purpose, row), &mut encrypted)
            .map_err(|_| Error::Encryption)?;
        Ok([nonce.as_ref().as_slice(), &encrypted].concat())
    }

    /// `None` when the value was sealed for another purpose or row, or with another master key.
    pub fn open(&self, purpose: Purpose, row: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (nonce, encrypted) = sealed.split_at_checked(NONCE_LEN)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut value = encrypted.to_vec();
        let value = self
            .0
            .open_in_place(nonce, place(purpose, row), &mut value)
            .ok()?;
        Some(value.to_vec())
    }
}

/// What the encryption binds to a value. No name has a line break, so two places never give the same bytes.
fn place(purpose: Purpose, row: &[u8]) -> Aad<Vec<u8>> {
    Aad::from([purpose.name().as_bytes(), b"\n", row].concat())
}

#[cfg(test)]
mod tests;
