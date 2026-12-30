//! The command `join`: checks this Machine first, then asks the Server, and then saves the identity.

use std::fmt;
use std::io::BufRead;
use std::path::Path;

use infra_protocol::{JoinRequest, PROTOCOL_VERSION, is_machine_name};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};
use uuid::Uuid;

use crate::identity::{self, Folder, Identity};
use crate::link::{self, Address, Limits};
use crate::proof::Proof;

const HOST_NAME: &str = "/proc/sys/kernel/hostname";
/// The kernel lets only root read it.
const PRODUCT_UUID: &str = "sys/class/dmi/id/product_uuid";
const SYSTEMD_RUNS: &str = "run/systemd/system";
/// systemd writes the first one, for example in LXC, but only when the engine names itself. Docker writes the second one.
const IN_A_CONTAINER: [&str; 2] = ["run/systemd/container", ".dockerenv"];
const POSSIBLY_ADDED: &str =
    "Infra possibly added this Machine. Look at the page Machines before you try again.";

#[derive(Debug)]
pub enum Error {
    Folder(identity::Error),
    NoProof,
    HostName,
    Key,
    Link(link::Error),
    /// The answer has another authority, or a certificate that does not fit the key.
    WrongAnswer,
    NotSaved(identity::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Folder(error) => error.fmt(formatter),
            Self::NoProof => formatter.write_str(
                "The standard input has no proof to join. Copy the whole command from the page Machines of Infra.",
            ),
            Self::HostName => formatter.write_str(
                "Infra cannot use the host name of this Machine. It needs 1 to 64 letters, digits, dots, hyphens or underscores.",
            ),
            Self::Key => formatter.write_str("The Agent cannot make a key."),
            Self::Link(error) if error.has_possibly_joined() => {
                write!(formatter, "{error} {POSSIBLY_ADDED}")
            }
            Self::Link(error) => error.fmt(formatter),
            Self::WrongAnswer => write!(
                formatter,
                "The Agent does not accept the answer of Infra. {POSSIBLY_ADDED}"
            ),
            Self::NotSaved(error) => write!(formatter, "{error} {POSSIBLY_ADDED}"),
        }
    }
}

impl std::error::Error for Error {}

/// Gives the name with which the Machine joined. NOTE: nothing goes out before each check of this Machine passed.
pub async fn join(folder: &Path, address: &Address, input: impl BufRead) -> Result<String, Error> {
    let folder = Folder::open(folder).map_err(Error::Folder)?;
    let new_file = folder.new_file().map_err(Error::Folder)?;
    let proof = Proof::read(input).ok_or(Error::NoProof)?;
    let name = host_name(Path::new(HOST_NAME)).ok_or(Error::HostName)?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| Error::Key)?;
    let request = JoinRequest {
        protocol_version: PROTOCOL_VERSION,
        proof: proof.text,
        certificate_request: certificate_request(&key).ok_or(Error::Key)?,
        name: name.clone(),
        hardware_id: hardware_id(Path::new("/")),
    };
    let answer = link::join(address, &proof.fingerprint, &request, Limits::default())
        .await
        .map_err(Error::Link)?;
    let identity = Identity {
        format_version: identity::FORMAT_VERSION,
        address: address.to_string(),
        machine_id: answer.machine_id,
        private_key: key.serialize_pem(),
        certificate: answer.certificate,
        certificate_authority: answer.certificate_authority,
    };
    let is_usable = identity
        .open()
        .is_some_and(|own| own.authority == proof.fingerprint);
    if !is_usable {
        return Err(Error::WrongAnswer);
    }
    new_file.save(&identity).map_err(Error::NotSaved)?;
    Ok(name)
}

fn host_name(file: &Path) -> Option<String> {
    let name = std::fs::read_to_string(file).ok()?;
    let name = name.trim_end_matches('\n');
    is_machine_name(name).then(|| name.to_owned())
}

/// The ID that the firmware gives. Without one, the Machine still joins.
/// NOTE: a container sees the ID of its host. Not each one has a mark, but most run without systemd.
fn hardware_id(root: &Path) -> Option<String> {
    let is_container = IN_A_CONTAINER.iter().any(|mark| root.join(mark).exists());
    if is_container || !root.join(SYSTEMD_RUNS).is_dir() {
        return None;
    }
    let id = std::fs::read_to_string(root.join(PRODUCT_UUID)).ok()?;
    let id = id.trim();
    Uuid::parse_str(id).is_ok().then(|| id.to_owned())
}

/// The Server takes only the public key of it, so it asks for nothing.
fn certificate_request(key: &KeyPair) -> Option<String> {
    let request = CertificateParams::default().serialize_request(key).ok()?;
    request.pem().ok()
}

#[cfg(test)]
mod tests;
