//! `infra-agent run` on a Machine that joined: its connections, its answers, its report, its start, its service, its
//! revocation, a copy of its identity and a new installation of its Machine.

mod answers;
mod cloned;
mod connection;
mod old_version;
mod process;
mod reinstalled;
mod report;
mod report_rpm;
mod revoked;
mod scripted_server;
mod start;
mod systemd;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::KeyPair;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::Value;
use uuid::Uuid;

use crate::TestResult;
use crate::machine_container::{IDENTITY, Machine, UBUNTU, new_proof};
use crate::running_infra::{Browser, Infra, forms_in_a_log};

const COUNTED: &str = "SELECT coalesce(sum(machine_count), 0)::bigint FROM machines.join_proofs";
const IDENTITY_ID: &str = "SELECT id FROM machines.identities WHERE machine_id = $1";

/// What `identity.json` has. NOTE: no `Debug`, and no message shows it, because it has the private key.
#[derive(Clone, PartialEq)]
struct Identity(Value);

impl Identity {
    fn read(machine: &Machine) -> TestResult<Self> {
        Ok(Self(serde_json::from_str(
            &machine.say(&["cat", IDENTITY])?,
        )?))
    }

    fn text(&self, field: &str) -> TestResult<&str> {
        Ok(self.0[field]
            .as_str()
            .ok_or(format!("{field} is no text"))?)
    }

    fn key(&self) -> TestResult<KeyPair> {
        Ok(KeyPair::from_pem(self.text("private_key")?)?)
    }

    /// In DER.
    fn certificate(&self) -> TestResult<Vec<u8>> {
        let pem = self.text("certificate")?;
        Ok(CertificateDer::from_pem_slice(pem.as_bytes())?.to_vec())
    }

    /// The same identity with another certificate, as a renewal leaves it.
    fn with(&self, certificate: &[u8]) -> Self {
        let mut identity = self.clone();
        identity.0["certificate"] = pem(certificate).into();
        identity
    }

    /// The ID that the certificate names.
    async fn id(&self, infra: &Infra) -> TestResult<Uuid> {
        let machine: Uuid = self.text("machine_id")?.parse()?;
        let id = sqlx::query_scalar(IDENTITY_ID).bind(machine);
        Ok(id.fetch_one(&infra.database.pool).await?)
    }

    /// Each form in which a log can have the key or the certificate.
    fn secrets(&self) -> TestResult<Vec<String>> {
        let mut secrets = Vec::new();
        for field in ["private_key", "certificate"] {
            let lines = self.text(field)?.lines().filter(|line| line.len() == 64);
            secrets.extend(lines.map(str::to_owned));
        }
        secrets.extend(forms_in_a_log(self.key()?.serialized_der()));
        secrets.extend(forms_in_a_log(&self.certificate()?));
        Ok(secrets)
    }
}

fn pem(certificate: &[u8]) -> String {
    let mut pem = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for (place, sign) in STANDARD.encode(certificate).chars().enumerate() {
        if place > 0 && place % 64 == 0 {
            pem.push('\n');
        }
        pem.push(sign);
    }
    pem + "\n-----END CERTIFICATE-----\n"
}

/// A Server and a Machine that joined it. Nothing of the Agent runs.
async fn joined_machine(test: &str) -> TestResult<(Infra, String, Machine)> {
    let (infra, _, proof, machine) =
        joined_machine_with(test, UBUNTU, "deb", &["dpkg", "--install"]).await?;
    Ok((infra, proof, machine))
}

/// The same with another image, and with the browser that made the proof.
async fn joined_machine_with(
    test: &str,
    image: &str,
    ending: &str,
    install: &[&str],
) -> TestResult<(Infra, Browser, String, Machine)> {
    let infra = Infra::start(test).await?;
    let (browser, proof) = new_proof(&infra).await?;
    let machine = Machine::start(image, "web-01", ending, install)?;
    let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
    assert_eq!(code, Some(0), "{said}");
    Ok((infra, browser, proof, machine))
}
