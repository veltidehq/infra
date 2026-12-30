//! The join of a new Machine: the count of its proof, the Machine, its identity and the entry, in one transaction.

use infra_protocol::{JoinAnswer, JoinRequest, is_machine_name};
use sqlx::PgPool;
use uuid::Uuid;

use super::certificates::{AgentKey, OpenAuthority};
use super::{Error, in_time, proofs, replacement};
use crate::history::{self, Action, Outcome, Person};

const FIRST_GENERATION: i32 = 1;

/// Counts and checks in one statement, so that a join and a withdrawal at the same time have an order.
const COUNT: &str = "UPDATE machines.join_proofs SET machine_count = machine_count + 1
    WHERE secret_hash = $1 AND withdrawn_at IS NULL AND expires_at > now() RETURNING id";
const IS_WITHDRAWN: &str =
    "SELECT withdrawn_at IS NOT NULL FROM machines.join_proofs WHERE secret_hash = $1";
const NEW_MACHINE: &str =
    "INSERT INTO machines.machines (id, name, join_proof_id, hardware_id, possible_replacement_of)
    VALUES ($1, $2, $3, $4, $5)";
const NEW_IDENTITY: &str =
    "INSERT INTO machines.identities (id, machine_id, joined_as, generation, public_key)
    VALUES ($1, $2, $2, $3, $4)";

/// Always makes a new Machine and changes no other one. The same hardware only makes Infra ask a person.
pub async fn join(
    pool: &PgPool,
    authority: &OpenAuthority,
    request: &JoinRequest,
) -> Result<JoinAnswer, Error> {
    let secret_hash = proofs::read(&request.proof).ok_or(Error::InvalidRequest)?;
    let key = AgentKey::read(&request.certificate_request).ok_or(Error::InvalidRequest)?;
    if !is_machine_name(&request.name) {
        return Err(Error::InvalidRequest);
    }
    let hardware = replacement::read_hardware_id(request.hardware_id.as_deref())?;
    let name = &request.name;
    in_time(save(pool, authority, &secret_hash, &key, name, hardware)).await
}

async fn save(
    pool: &PgPool,
    authority: &OpenAuthority,
    secret_hash: &[u8],
    key: &AgentKey,
    name: &str,
    hardware: Option<Uuid>,
) -> Result<JoinAnswer, Error> {
    let mut transaction = pool.begin().await?;
    let counted = sqlx::query_scalar(COUNT).bind(secret_hash);
    let proof: Option<Uuid> = counted.fetch_optional(&mut *transaction).await?;
    let Some(proof) = proof else {
        let is_withdrawn = sqlx::query_scalar(IS_WITHDRAWN).bind(secret_hash);
        return Err(
            match is_withdrawn.fetch_optional(&mut *transaction).await? {
                Some(true) => Error::ProofWithdrawn,
                Some(false) => Error::ProofEnded,
                None => Error::ProofUnknown,
            },
        );
    };
    let older = match hardware {
        Some(hardware) => replacement::candidate(&mut transaction, hardware, name).await?,
        None => None,
    };
    let (machine, identity) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(NEW_MACHINE)
        .bind(machine)
        .bind(name)
        .bind(proof)
        .bind(hardware)
        .bind(older)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(NEW_IDENTITY)
        .bind(identity)
        .bind(machine)
        .bind(FIRST_GENERATION)
        .bind(key.der())
        .execute(&mut *transaction)
        .await?;
    // Before the commit, so that a failure here leaves no Machine without its certificate.
    let answer = JoinAnswer {
        machine_id: machine.to_string(),
        certificate: authority.sign_agent(key, identity, FIRST_GENERATION)?,
        certificate_authority: authority.pem(),
    };
    let (action, outcome) = (Action::MachineJoined, Outcome::DoneToMachine(machine));
    history::record(&mut transaction, action, Person::Agent, outcome).await?;
    transaction.commit().await?;
    Ok(answer)
}

#[cfg(test)]
pub mod tests;
