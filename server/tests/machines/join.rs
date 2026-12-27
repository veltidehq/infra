//! A good join: the Machine, its identity and its entry, joins that look the same, and a join that the database does not save.

use std::time::{Duration, Instant};

use serde_json::json;
use tokio::task::JoinSet;
use uuid::Uuid;
use x509_parser::parse_x509_certificate;

use super::certificate::assert_set_by_the_server;
use super::{
    MACHINE_JOINED, ask_to_join, assert_joined, authority, delay, join, join_refusal, remove_delay,
};
use crate::history::saved_together::{COMMIT_FAILS, ENTRY_FAILS, ENTRY_IS_LOST, LOSS, REFUSAL};
use crate::history::{PASSWORD_SET, SIGN_IN, entries};
use crate::joining::{CREATED, IDENTITY_CREATED, each_row, new_proof};
use crate::pretend_agent::{JOIN, Joined, PretendAgent, ask};
use crate::running_infra::{Infra, forms_in_a_log};
use crate::{TestResult, refused, secrets, signed_in_browser};

/// The Machine with the proof that let it in.
const MACHINE: &str = "SELECT name, join_proof_id FROM machines.machines WHERE id = $1";
const COUNT_OF_A_PROOF: &str =
    "SELECT machine_count::bigint FROM machines.join_proofs WHERE id = $1";
const IDENTITY: &str = "SELECT id, generation::bigint, public_key FROM machines.identities
    WHERE machine_id = $1";
/// Each row of the first Machine with its version, which also changes when a write keeps the values.
const ROWS_OF_A_MACHINE: &str = "SELECT one.xmin::text || one::text || two.xmin::text || two::text
    FROM machines.machines AS one JOIN machines.identities AS two ON two.machine_id = one.id
    WHERE one.id = $1";
const MACHINES_OF_ENTRIES: &str = "SELECT concat_ws(' ', action, result, machine_id)
    FROM history.entries WHERE machine_id IS NOT NULL ORDER BY occurred_at, id";

pub type Identity = (Uuid, i64, Vec<u8>);

pub async fn identity(infra: &Infra, machine: Uuid) -> TestResult<Identity> {
    let identity = sqlx::query_as(IDENTITY).bind(machine);
    Ok(identity.fetch_one(&infra.database.pool).await?)
}

#[tokio::test]
async fn container_a_join_makes_a_machine_an_identity_and_an_entry() -> TestResult {
    let infra = Infra::start("join").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    // Nobody uses this one, so a Machine that names it names the wrong proof.
    let newer = new_proof(&mut browser, &infra.database, "7 days").await?;

    let (agent, joined) = join(&infra, &proof.token, "web-01").await?;
    assert_joined(&infra, 1, "after the join").await?;
    let machine: (String, Uuid) = sqlx::query_as(MACHINE)
        .bind(joined.machine_id)
        .fetch_one(pool)
        .await?;
    assert_eq!(machine, ("web-01".to_owned(), proof.id));
    let count: i64 = sqlx::query_scalar(COUNT_OF_A_PROOF)
        .bind(proof.id)
        .fetch_one(pool)
        .await?;
    assert_eq!(count, 1, "the proof of the Machine");
    let (id, generation, public_key) = identity(&infra, joined.machine_id).await?;
    assert_eq!(generation, 1);
    let has_the_key = public_key.ends_with(agent.key.public_key_raw());
    assert!(has_the_key, "the identity has another public key");
    let is_own_authority = joined.authority == authority(&infra).await?;
    assert!(is_own_authority, "the answer has another authority");
    assert_set_by_the_server(&joined, id, &agent.key)?;

    // The entry of the join, and only this one, says which Machine it is about.
    let expected = [
        IDENTITY_CREATED,
        PASSWORD_SET,
        SIGN_IN,
        CREATED,
        CREATED,
        MACHINE_JOINED,
    ];
    assert_eq!(entries(&infra).await?, expected);
    let about: Vec<String> = sqlx::query_scalar(MACHINES_OF_ENTRIES)
        .fetch_all(pool)
        .await?;
    let machine = joined.machine_id;
    assert_eq!(about, [format!("machine_joined done {machine}")]);

    // The proof works for several Machines.
    let (second, _) = join(&infra, &proof.token, "db-01").await?;
    assert_joined(&infra, 2, "after the second join").await?;

    // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
    let rows = each_row(&infra.database).await?;
    assert!(rows.contains("web-01"), "the rows of the test are others");
    let mut hidden = [proof.plain_forms(), newer.plain_forms()].concat();
    for agent in [&agent, &second] {
        hidden.extend(agent.secrets());
    }
    for (position, form) in hidden.iter().enumerate() {
        assert!(!rows.contains(form.as_str()), "a row has form {position}");
    }
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(newer.secrets());
    secrets.extend(hidden);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// No name, address or key ever finds an existing Machine: this address, this key and this name are all the same.
#[tokio::test]
async fn container_the_same_name_and_key_make_a_new_machine() -> TestResult {
    let infra = Infra::start("same_name").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let rows = async |machine: Uuid| -> TestResult<String> {
        let rows = sqlx::query_scalar(ROWS_OF_A_MACHINE).bind(machine);
        Ok(rows.fetch_one(&infra.database.pool).await?)
    };

    let agent = PretendAgent::new()?;
    let body = agent.body(&proof.token, "web-01");
    let first = Joined::read(&ask_to_join(&infra, &body).await?)?;
    let before = rows(first.machine_id).await?;
    let second = Joined::read(&ask_to_join(&infra, &body).await?)?;
    assert_joined(&infra, 2, "after the same join two times").await?;
    assert_ne!(first.machine_id, second.machine_id);
    let is_same = rows(first.machine_id).await? == before;
    assert!(is_same, "the second join changed the first Machine");
    let (first_id, ..) = identity(&infra, first.machine_id).await?;
    let (second_id, ..) = identity(&infra, second.machine_id).await?;
    assert_ne!(first_id, second_id, "one identity for two Machines");
    assert_set_by_the_server(&second, second_id, &agent.key)?;
    // With the number that the library makes from the key, both certificates would have the same one.
    let (_, one) = parse_x509_certificate(&first.certificate)?;
    let (_, two) = parse_x509_certificate(&second.certificate)?;
    assert_ne!(one.raw_serial(), two.raw_serial());

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_join_and_its_entry_are_saved_together() -> TestResult {
    let infra = Infra::start("join_together").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let agent = PretendAgent::new()?;
    let body = agent.body(&proof.token, "web-01");
    for function in [REFUSAL, LOSS] {
        sqlx::raw_sql(function).execute(pool).await?;
    }
    let before = entries(&infra).await?;
    for planted in [ENTRY_FAILS, ENTRY_IS_LOST, COMMIT_FAILS] {
        let name = planted.name;
        sqlx::raw_sql(planted.plant).execute(pool).await?;
        let answer = ask_to_join(&infra, &body).await?;
        assert_eq!(join_refusal(&answer), refused(503, "not_ready"), "{name}");
        assert_joined(&infra, 0, name).await?;
        assert_eq!(entries(&infra).await?, before, "{name}");
        sqlx::raw_sql(planted.remove).execute(pool).await?;
    }
    // Without a planted failure the same join passes, so each failure above had that cause.
    Joined::read(&ask_to_join(&infra, &body).await?)?;
    assert_joined(&infra, 1, "without a failure").await?;

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_joins_at_the_same_time_all_count() -> TestResult {
    const TOGETHER: i64 = 8;
    let infra = Infra::start("joins_together").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let authority = authority(&infra).await?;
    let mut joins = JoinSet::new();
    for number in 0..TOGETHER {
        let (address, authority) = (infra.agent_port.clone(), authority.clone());
        let agent = PretendAgent::new()?;
        let body = agent.body(&proof.token, &format!("web-{number}"));
        joins.spawn(async move {
            let answer = ask(&address, &authority, "POST", JOIN, &body.to_string()).await;
            answer.map_err(|error| error.to_string())
        });
    }
    while let Some(answer) = joins.join_next().await {
        Joined::read(&answer??)?;
    }
    assert_joined(&infra, TOGETHER, "after 8 joins together").await?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// A newer Agent joins an older Server: it gets the answer of version 1, whose fields `Joined::read` checks.
#[tokio::test]
async fn container_a_newer_agent_gets_the_answer_of_this_version() -> TestResult {
    let infra = Infra::start("newer_agent").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let agent = PretendAgent::new()?;
    let mut body = agent.body(&proof.token, "web-01");
    body["protocol_version"] = json!(2);
    body["hardware"] = json!({"serial": "a field that this Server does not know"});
    Joined::read(&ask_to_join(&infra, &body).await?)?;
    assert_joined(&infra, 1, "after the join of a newer Agent").await?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(forms_in_a_log(agent.key.serialized_der()));
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// The Agent waits 30 s, and the Server says after at most 5 s that the database is late.
#[tokio::test]
async fn container_a_join_ends_in_time_when_the_database_is_late() -> TestResult {
    let infra = Infra::start("late_join").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    delay(&infra, "INSERT ON machines.machines", 8.0).await?;
    let agent = PretendAgent::new()?;
    let begin = Instant::now();
    let answer = ask_to_join(&infra, &agent.body(&proof.token, "web-01")).await?;
    assert_eq!(join_refusal(&answer), refused(503, "not_ready"));
    assert!(begin.elapsed() < Duration::from_secs(6), "the answer");
    // The Server gave the join up, so all of it is saved, or nothing.
    remove_delay(&infra).await?;
    let machines = "SELECT count(*) FROM machines.machines";
    let machines = infra.database.number(machines).await?;
    assert_joined(&infra, machines, "after a late join").await?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
