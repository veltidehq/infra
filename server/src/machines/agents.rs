//! The Agents that joined: the check of their identity and of their session at each request, and the renewal of their certificate.

use infra_protocol::RenewalAnswer;
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use super::certificates::OpenAuthority;
use super::client_certificate::{AgentName, ClientCertificate};
use super::{Error, in_time};

const IDENTITY: &str =
    "SELECT machine_id, joined_as, revoked_at IS NOT NULL, conflict_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3";
// NOTE: not `FOR KEY SHARE`, which does not wait for an UPDATE.
const SHARED_IDENTITY: &str =
    "SELECT machine_id, joined_as, revoked_at IS NOT NULL, conflict_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3 FOR SHARE";
const LOCKED_IDENTITY: &str =
    "SELECT machine_id, joined_as, revoked_at IS NOT NULL, conflict_at IS NOT NULL FROM machines.identities
    WHERE id = $1 AND generation = $2 AND public_key = $3 FOR NO KEY UPDATE";
const IS_NEWEST: &str = "SELECT replaced_at IS NULL FROM machines.agent_sessions
    WHERE identity_id = $1 AND id = $2";

/// An Agent whose identity has no end and no conflict.
pub struct KnownAgent {
    /// The Machine whose record the Agent continues now.
    pub machine: Uuid,
    /// The Machine that its join made. The Agent only knows this one, and names it in each report.
    pub joined_as: Uuid,
    pub(super) name: AgentName,
}

/// Gives the Machine of this certificate. Its ID, generation and key must be those of one row without an end or a conflict.
/// NOTE: it holds no database connection after its answer, because a request for work then waits for a minute.
pub async fn identify(pool: &PgPool, shown: &ClientCertificate) -> Result<Uuid, Error> {
    Ok(in_time(find(pool, IDENTITY, shown)).await?.machine)
}

/// The same question again for a request that has its number, after a wait. Its session must still be the newest one.
pub async fn identify_newest(
    pool: &PgPool,
    shown: &ClientCertificate,
    session: Uuid,
) -> Result<(), Error> {
    let answer = async {
        let agent = find(pool, IDENTITY, shown).await?;
        check_newest(pool, &agent, session).await
    };
    in_time(answer).await
}

/// The same question in the transaction of a change of `machine`. A takeover can have given its Agent another Machine.
/// Until the end of the transaction, a revocation, a conflict and a newer session wait.
/// NOTE: call it as the last step before the commit, so that none of them waits for the change itself.
pub async fn confirm(
    connection: &mut PgConnection,
    machine: Uuid,
    shown: &ClientCertificate,
    session: Uuid,
) -> Result<(), Error> {
    let agent = find(&mut *connection, SHARED_IDENTITY, shown).await?;
    if agent.machine != machine {
        tracing::info!(%machine, "an Agent got the record of another Machine during this request");
        return Err(Error::OtherMachine);
    }
    // NOTE: a second statement, because the first one reads each other table as it was before its wait for the lock.
    check_newest(connection, &agent, session).await
}

/// Until the end of this transaction, each other request of the identity waits.
pub async fn lock(
    connection: &mut PgConnection,
    shown: &ClientCertificate,
) -> Result<KnownAgent, Error> {
    find(connection, LOCKED_IDENTITY, shown).await
}

async fn check_newest(
    database: impl PgExecutor<'_>,
    agent: &KnownAgent,
    session: Uuid,
) -> Result<(), Error> {
    let machine = agent.machine;
    let is_newest = sqlx::query_scalar(IS_NEWEST)
        .bind(agent.name.identity)
        .bind(session);
    let is_newest: Option<bool> = is_newest.fetch_optional(database).await?;
    match is_newest {
        Some(true) => Ok(()),
        Some(false) => {
            tracing::info!(%machine, "an Agent opened a newer session during this request");
            Err(Error::SessionReplaced)
        }
        None => {
            tracing::info!(%machine, "Infra lost the session of an Agent during this request");
            Err(Error::SessionUnknown)
        }
    }
}

async fn find(
    database: impl PgExecutor<'_>,
    question: &'static str,
    shown: &ClientCertificate,
) -> Result<KnownAgent, Error> {
    if let Some(name) = shown.name {
        let identity = sqlx::query_as(question)
            .bind(name.identity)
            .bind(name.generation)
            .bind(&shown.public_key);
        let identity: Option<(Uuid, Uuid, bool, bool)> = identity.fetch_optional(database).await?;
        match identity {
            Some((machine, joined_as, false, false)) => {
                return Ok(KnownAgent {
                    machine,
                    joined_as,
                    name,
                });
            }
            Some((machine, _, true, _)) => {
                tracing::warn!(%machine, "Infra refused an Agent that somebody revoked");
                return Err(Error::IdentityRevoked);
            }
            Some((machine, _, false, true)) => {
                tracing::warn!(%machine, "Infra refused an Agent whose identity two Agents use");
                return Err(Error::IdentityConflict);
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
