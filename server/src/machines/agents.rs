//! The Agents that joined: the check of their identity at each request, and the renewal of their certificate.

use infra_protocol::RenewalAnswer;
use sqlx::PgPool;
use uuid::Uuid;

use super::certificates::OpenAuthority;
use super::client_certificate::ClientCertificate;
use super::{Error, in_time};

const MACHINE: &str = "SELECT machine_id FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3";

/// Gives the Machine of this certificate. The ID, the generation and the key must be those of one row.
/// NOTE: it holds no database connection after its answer, because a request for work then waits for a minute.
pub async fn identify(pool: &PgPool, shown: &ClientCertificate) -> Result<Uuid, Error> {
    if let Some(name) = shown.name {
        let machine = sqlx::query_scalar(MACHINE)
            .bind(name.identity)
            .bind(name.generation)
            .bind(&shown.public_key);
        let machine = in_time(async { Ok(machine.fetch_optional(pool).await?) }).await?;
        if let Some(machine) = machine {
            return Ok(machine);
        }
    }
    let name = shown.name.map(|name| name.uri()).unwrap_or_default();
    tracing::warn!(name, "Infra does not know the identity of an Agent");
    Err(Error::IdentityUnknown)
}

/// A new certificate for the same key and identity. It writes no row, so a lost answer costs nothing.
pub fn renew(
    authority: &OpenAuthority,
    machine: Uuid,
    shown: &ClientCertificate,
) -> Result<RenewalAnswer, Error> {
    let certificate = authority.renew(shown)?;
    tracing::info!(%machine, "an Agent has a new certificate");
    Ok(RenewalAnswer { certificate })
}

#[cfg(test)]
mod tests;
