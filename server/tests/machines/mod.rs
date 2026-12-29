//! The Machines: a pretend Agent joins at the Agent port of the real program, and the list shows its Machine.

mod certificate;
mod interrupted;
mod join;
mod list;
mod port;
mod refused;
mod unreadable;

use std::time::{Duration, Instant};

use serde_json::Value;
use sqlx::AssertSqlSafe;
use tokio::time::sleep;

use crate::history::entries;
use crate::pretend_agent::{JOIN, Joined, PretendAgent, ask};
use crate::running_infra::{Answer, Infra};
use crate::{TestResult, refusal};

pub use certificate::assert_set_by_the_server;

const MACHINES: &str = "/api/v1/machines";
pub const MACHINE_JOINED: &str = "machine_joined agent done";
const AUTHORITY: &str = "SELECT certificate FROM machines.certificate_authorities";
/// A write that waits in PostgreSQL. A test knows then which of two requests came first.
const SLEEPING: &str = "SELECT count(*) FROM pg_stat_activity
    WHERE datname = current_database() AND wait_event = 'PgSleep'";

/// The certificate of the authority, which each Agent of a test trusts.
pub async fn authority(infra: &Infra) -> TestResult<Vec<u8>> {
    let certificate = sqlx::query_scalar(AUTHORITY).fetch_one(&infra.database.pool);
    Ok(certificate.await?)
}

/// Sends one body to the address of a join.
async fn ask_to_join(infra: &Infra, body: &Value) -> TestResult<Answer> {
    let authority = authority(infra).await?;
    ask(
        &infra.agent_port,
        &authority,
        "POST",
        JOIN,
        &body.to_string(),
    )
    .await
}

/// A Machine with the host name `name` that joins with a key of its own.
pub async fn join(infra: &Infra, proof: &str, name: &str) -> TestResult<(PretendAgent, Joined)> {
    let agent = PretendAgent::new()?;
    let answer = ask_to_join(infra, &agent.body(proof, name)).await?;
    Ok((agent, Joined::read(&answer)?))
}

/// The four places that a join changes, and that must always say the same number.
async fn assert_joined(infra: &Infra, expected: i64, when: &str) -> TestResult {
    let rows = |question| infra.database.number(question);
    let machines = rows("SELECT count(*) FROM machines.machines").await?;
    let identities = rows("SELECT count(*) FROM machines.identities").await?;
    let counted = "SELECT coalesce(sum(machine_count), 0)::bigint FROM machines.join_proofs";
    let counted = rows(counted).await?;
    let entries = entries(infra).await?;
    let entries = entries.iter().filter(|one| *one == MACHINE_JOINED).count();
    let found = (machines, identities, counted, i64::try_from(entries)?);
    let expected = (expected, expected, expected, expected);
    assert_eq!(found, expected, "Machines, identities, count: {when}");
    Ok(())
}

/// From now on, `change` of a table waits `seconds` in PostgreSQL before it is done.
pub async fn delay(infra: &Infra, change: &str, seconds: f32) -> TestResult {
    let statement = format!(
        "CREATE FUNCTION machines.wait() RETURNS trigger LANGUAGE plpgsql AS
            $$ BEGIN PERFORM pg_sleep({seconds}); RETURN new; END $$;
        CREATE TRIGGER wait BEFORE {change} FOR EACH ROW EXECUTE FUNCTION machines.wait();"
    );
    sqlx::raw_sql(AssertSqlSafe(statement))
        .execute(&infra.database.pool)
        .await?;
    Ok(())
}

/// Removes the function of `delay` with its trigger. It waits until each delayed write is over.
pub async fn remove_delay(infra: &Infra) -> TestResult {
    sqlx::raw_sql("DROP FUNCTION machines.wait() CASCADE")
        .execute(&infra.database.pool)
        .await?;
    Ok(())
}

/// Whether a delayed write waits now.
pub async fn is_write_delayed(infra: &Infra) -> TestResult<bool> {
    Ok(infra.database.number(SLEEPING).await? > 0)
}

/// Waits until a delayed write is there.
pub async fn wait_for_delayed_write(infra: &Infra) -> TestResult {
    let begin = Instant::now();
    while !is_write_delayed(infra).await? {
        if begin.elapsed() > Duration::from_secs(5) {
            return Err("no write waits in PostgreSQL".into());
        }
        sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

/// The status and the code of a refusal at the Agent port.
/// NOTE: never the body of a success, because a join that must fail is no reason to print a certificate.
fn join_refusal(answer: &Answer) -> (u16, String) {
    if answer.status == 201 {
        return (201, "the Machine joined".to_owned());
    }
    refusal(answer)
}
