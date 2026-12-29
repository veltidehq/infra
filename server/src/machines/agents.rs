//! The Agents that joined: the check of their identity at each request, and the renewal of their certificate.

use infra_protocol::RenewalAnswer;
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use super::certificates::OpenAuthority;
use super::client_certificate::ClientCertificate;
use super::{Error, in_time};

const IDENTITY: &str = "SELECT machine_id, revoked_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3";
// NOTE: not `FOR KEY SHARE`, which does not wait for an UPDATE.
const LOCKED_IDENTITY: &str = "SELECT machine_id, revoked_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3 FOR SHARE";

/// Gives the Machine of this certificate. The ID, the generation and the key must be those of one row, and it must have no end.
/// NOTE: it holds no database connection after its answer, because a request for work then waits for a minute.
pub async fn identify(pool: &PgPool, shown: &ClientCertificate) -> Result<Uuid, Error> {
    in_time(find(pool, IDENTITY, shown)).await
}

/// The same question in the transaction of a change of the Agent. Until its end, a revocation waits.
/// NOTE: call it as the last step before the commit, so that no revocation waits for the change itself.
pub async fn confirm(
    connection: &mut PgConnection,
    shown: &ClientCertificate,
) -> Result<(), Error> {
    find(connection, LOCKED_IDENTITY, shown).await?;
    Ok(())
}

async fn find(
    database: impl PgExecutor<'_>,
    question: &'static str,
    shown: &ClientCertificate,
) -> Result<Uuid, Error> {
    if let Some(name) = shown.name {
        let identity = sqlx::query_as(question)
            .bind(name.identity)
            .bind(name.generation)
            .bind(&shown.public_key);
        let identity: Option<(Uuid, bool)> = identity.fetch_optional(database).await?;
        match identity {
            Some((machine, false)) => return Ok(machine),
            Some((machine, true)) => {
                tracing::warn!(%machine, "Infra refused an Agent that somebody revoked");
                return Err(Error::IdentityRevoked);
            }
            None => {}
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
