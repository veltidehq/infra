//! The Machines: a pretend Agent joins at the Agent port of the real program, and the list shows its Machine.

mod certificate;
mod interrupted;
mod join;
mod list;
mod port;
mod refused;
mod unreadable;

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::AssertSqlSafe;
use tokio::net::TcpStream;
use tokio::time::sleep;
use uuid::Uuid;

use crate::history::entries;
use crate::pretend_agent::{
    JOIN, Joined, PretendAgent, ask, send, settings, shake_hands_with, shown,
};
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
    join_on(infra, proof, name, None).await
}

/// The same on a Machine with this hardware ID.
pub async fn join_on(
    infra: &Infra,
    proof: &str,
    name: &str,
    hardware_id: Option<&str>,
) -> TestResult<(PretendAgent, Joined)> {
    let mut agent = PretendAgent::new()?;
    agent.hardware_id = hardware_id.map(str::to_owned);
    let answer = ask_to_join(infra, &agent.body(proof, name)).await?;
    Ok((agent, Joined::read(&answer)?))
}

/// The same request two times, so the Server finds a second Agent with this identity.
pub async fn open_one_session_two_times(
    infra: &Infra,
    agent: &PretendAgent,
    joined: &Joined,
) -> TestResult {
    let own = shown(&[&joined.certificate], &agent.key)?;
    let id = Uuid::now_v7().to_string();
    let body = json!({"protocol_version": 1, "session_id": id, "request_number": 1}).to_string();
    for expected in [200, 403] {
        let stream = TcpStream::connect(&infra.agent_port).await?;
        let settings = settings(&joined.authority, Some(&own))?;
        let mut stream = shake_hands_with(stream, settings).await?;
        let head = format!(
            "POST /agent/v1/session HTTP/1.1\r\nContent-Length: {}",
            body.len()
        );
        let answer = send(&mut stream, &head, &body).await?;
        assert_eq!(answer.status, expected, "{answer:?}");
    }
    Ok(())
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
    delay_when(infra, change, "true", seconds).await
}

/// The same only for a row for which `condition` is true, for example `new.name = 'web-01'`.
pub async fn delay_when(infra: &Infra, change: &str, condition: &str, seconds: f32) -> TestResult {
    let statement = format!(
        "CREATE FUNCTION machines.wait() RETURNS trigger LANGUAGE plpgsql AS
            $$ BEGIN PERFORM pg_sleep({seconds}); RETURN new; END $$;
        CREATE TRIGGER wait BEFORE {change} FOR EACH ROW WHEN ({condition}) EXECUTE FUNCTION machines.wait();"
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
