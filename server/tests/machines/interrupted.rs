//! Joins that somebody interrupts: a stop of the program, and an Agent that leaves before its answer.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use super::{assert_joined, authority, delay, join, join_refusal, wait_for_delayed_write};
use crate::history::entries;
use crate::joining::new_proof;
use crate::pretend_agent::{
    JOIN, Joined, PretendAgent, ask, connect, join_and_leave, settings, shown,
};
use crate::running_infra::{Infra, assert_no_secret, guard};
use crate::{TestResult, refused, secrets, signed_in_browser};

/// As many as the Agent port takes together.
const CONNECTIONS: usize = 100;
const WITHDRAW: &str = "UPDATE machines.join_proofs SET withdrawn_at = now() WHERE id = $1";
const WAITING: &str = "SELECT count(*) FROM pg_stat_activity
    WHERE datname = current_database() AND wait_event_type = 'Lock'";
const REFUSED: &str = "machine_joined agent refused proof_withdrawn";
/// Shorter than the 10 s after which the Server ends a connection.
const WAIT_LIMIT: Duration = Duration::from_secs(5);
/// The Server ends the connection after 10 s and the join 2 s after its begin, so both sides have time on a busy computer.
const LATE: Duration = Duration::from_millis(9300);

/// A join as text, for a test that sends it in parts or leaves before the answer.
fn request(body: &str) -> String {
    let length = body.len();
    format!("POST {JOIN} HTTP/1.1\r\nHost: infra\r\nContent-Length: {length}\r\n\r\n{body}")
}

/// Waits until a join waits for a row that another transaction changed.
async fn wait_for_lock(infra: &Infra) -> TestResult {
    let begin = Instant::now();
    while infra.database.number(WAITING).await? == 0 {
        assert!(begin.elapsed() < WAIT_LIMIT, "no join waits");
        sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

async fn wait_for_refusals(infra: &Infra, number: usize) -> TestResult {
    let begin = Instant::now();
    let is_refused = |entry: &&String| *entry == REFUSED;
    while entries(infra).await?.iter().filter(is_refused).count() != number {
        assert!(
            begin.elapsed() < WAIT_LIMIT,
            "refusal {number} has no entry"
        );
        sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// With more than one thread, because the test waits for the end of the program while the join runs.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_stop_waits_for_a_join_and_not_for_a_connection() -> TestResult {
    let mut infra = Infra::start("stop_and_join").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let own = authority(&infra).await?;
    let without_tls = TcpStream::connect(&infra.agent_port).await?;
    let silent = connect(&infra.agent_port, &own).await?;
    let mut half = connect(&infra.agent_port, &own).await?;
    half.write_all(format!("POST {JOIN} HTTP/1.1\r\n").as_bytes())
        .await?;
    half.flush().await?;
    // The join of this one began, and its body never ends.
    let mut without_body = connect(&infra.agent_port, &own).await?;
    let head = format!("POST {JOIN} HTTP/1.1\r\nHost: infra\r\nContent-Length: 900\r\n\r\n{{");
    without_body.write_all(head.as_bytes()).await?;
    without_body.flush().await?;

    delay(&infra, "INSERT ON machines.machines", 1.0).await?;
    let agent = PretendAgent::new()?;
    let body = agent.body(&proof.token, "web-01").to_string();
    let address = infra.agent_port.clone();
    let running = tokio::spawn(async move {
        let answer = ask(&address, &own, "POST", JOIN, &body).await;
        let answer = answer.map_err(|error| error.to_string())?;
        Joined::read(&answer).map_err(|error| error.to_string())
    });
    wait_for_delayed_write(&infra).await?;
    let begin = Instant::now();
    let log = infra.stop_program()?;
    let time = begin.elapsed();
    assert!(time < Duration::from_secs(5), "stopped after {time:?}");
    running.await??;
    assert!(log.contains("Infra stopped"), "no clean stop");
    assert!(!log.contains("a request did not end in time"));
    assert_joined(&infra, 1, "after the stop").await?;
    drop((without_tls, silent, half, without_body));

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    assert_no_secret(&log, &secrets, &infra.master_key)?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}

/// Waits until nobody takes connections at this address. The log has the stop signal a moment before that.
async fn wait_for_closed_port(address: &str) -> TestResult {
    let begin = Instant::now();
    // The join that keeps the program open has only 2 s.
    while begin.elapsed() < Duration::from_secs(1) {
        match TcpStream::connect(address).await {
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => return Ok(()),
            _ => sleep(Duration::from_millis(5)).await,
        }
    }
    Err("the Agent port still takes connections during the stop".into())
}

/// The refusal writes its entry after the join, when the program already closes its connections to the database.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_join_that_is_refused_during_a_stop_keeps_its_entry() -> TestResult {
    let mut infra = Infra::start("stop_and_refusal").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let own = authority(&infra).await?;
    // The join waits for this withdrawal, which ends after the stop signal.
    let mut withdrawal = infra.database.pool.begin().await?;
    let withdrawn = sqlx::query(WITHDRAW).bind(proof.id);
    withdrawn.execute(&mut *withdrawal).await?;
    let agent = PretendAgent::new()?;
    let body = agent.body(&proof.token, "web-01").to_string();
    let address = infra.agent_port.clone();
    let running = tokio::spawn(async move {
        let answer = ask(&address, &own, "POST", JOIN, &body).await;
        answer.map_err(|error| error.to_string())
    });
    wait_for_lock(&infra).await?;
    infra.begin_stop().await?;
    // Else new joins hold the program open until its limit, and it ends without their answers.
    wait_for_closed_port(&infra.agent_port).await?;
    withdrawal.commit().await?;
    let log = infra.wait_for_end()?;
    let answer = running.await??;
    assert_eq!(join_refusal(&answer), refused(403, "proof_withdrawn"));
    let entries = entries(&infra).await?;
    assert_eq!(entries.last().map(String::as_str), Some(REFUSED));

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    assert_no_secret(&log, &secrets, &infra.master_key)?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}

/// The end of its connection does not end a join, and the program waits for a join that has no connection any more.
/// Else somebody can send the last byte late and try a withdrawn proof without an entry.
#[tokio::test]
async fn container_a_join_outlives_its_connection_and_a_stop_waits_for_its_entry() -> TestResult {
    let mut infra = Infra::start("join_outlives").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let own = authority(&infra).await?;
    let mut withdrawal = infra.database.pool.begin().await?;
    let withdrawn = sqlx::query(WITHDRAW).bind(proof.id);
    withdrawn.execute(&mut *withdrawal).await?;
    let agent = PretendAgent::new()?;
    let request = request(&agent.body(&proof.token, "web-01").to_string());
    let (most, last) = request.split_at(request.len() - 1);
    let begin = Instant::now();
    let mut stream = connect(&infra.agent_port, &own).await?;
    stream.write_all(most.as_bytes()).await?;
    stream.flush().await?;
    sleep(LATE.saturating_sub(begin.elapsed())).await;
    stream.write_all(last.as_bytes()).await?;
    stream.flush().await?;
    wait_for_lock(&infra).await?;
    let mut said = Vec::new();
    // NOTE: a reset is an end too.
    let _ = timeout(WAIT_LIMIT, stream.read_to_end(&mut said)).await?;
    assert_eq!(said.len(), 0, "the join ended before its connection");
    infra.begin_stop().await?;
    withdrawal.commit().await?;
    let log = infra.wait_for_end()?;
    let entries = entries(&infra).await?;
    assert_eq!(entries.last().map(String::as_str), Some(REFUSED));
    assert_joined(&infra, 0, "after the connection ended").await?;

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    assert_no_secret(&log, &secrets, &infra.master_key)?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}

/// Somebody who tries a proof and leaves at once must not stay hidden.
#[tokio::test]
async fn container_an_agent_that_leaves_does_not_hide_its_refusal() -> TestResult {
    let infra = Infra::start("agent_leaves").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let own = authority(&infra).await?;
    let mut withdrawal = infra.database.pool.begin().await?;
    let withdrawn = sqlx::query(WITHDRAW).bind(proof.id);
    withdrawn.execute(&mut *withdrawal).await?;
    let agent = PretendAgent::new()?;
    let request = request(&agent.body(&proof.token, "web-01").to_string());
    let mut stream = connect(&infra.agent_port, &own).await?;
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    wait_for_lock(&infra).await?;
    drop(stream);
    // Time for the Server to see the end of the connection, while the join still waits.
    sleep(Duration::from_millis(500)).await;
    withdrawal.commit().await?;
    wait_for_refusals(&infra, 1).await?;
    assert_joined(&infra, 0, "after the Agent left").await?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// The end of the connection comes with the request, so the Server reads both at the same time. A client that shows the
/// certificate of an Agent must not stay hidden either.
#[tokio::test]
async fn container_an_agent_that_leaves_with_its_request_does_not_hide_its_refusal() -> TestResult {
    let infra = Infra::start("agent_leaves_at_once").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let (joined_agent, joined) = join(&infra, &proof.token, "web-01").await?;
    let withdrawn = sqlx::query(WITHDRAW).bind(proof.id);
    withdrawn.execute(&infra.database.pool).await?;
    let agent = PretendAgent::new()?;
    let body = agent.body(&proof.token, "web-02").to_string();
    let own = shown(&[&joined.certificate], &joined_agent.key)?;
    for (number, own) in [(1, None), (2, Some(&own))] {
        let settings = settings(&joined.authority, own)?;
        join_and_leave(&infra.agent_port, settings, &body)?;
        wait_for_refusals(&infra, number).await?;
    }
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    secrets.extend(joined_agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// Else somebody could start joins without a limit, and each one waits for a connection to the database.
#[tokio::test]
async fn container_a_join_keeps_its_place_when_its_agent_leaves() -> TestResult {
    let infra = Infra::start("places_of_joins").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let own = authority(&infra).await?;
    let agent = PretendAgent::new()?;
    let request = request(&agent.body(&proof.token, "web-01").to_string());
    let mut streams = Vec::new();
    for _ in 0..CONNECTIONS {
        streams.push(connect(&infra.agent_port, &own).await?);
    }
    // Each join waits for this withdrawal, until its 2 s are over.
    let mut withdrawal = infra.database.pool.begin().await?;
    let withdrawn = sqlx::query(WITHDRAW).bind(proof.id);
    withdrawn.execute(&mut *withdrawal).await?;
    let begin = Instant::now();
    for mut stream in streams {
        stream.write_all(request.as_bytes()).await?;
        stream.shutdown().await?;
    }
    connect(&infra.agent_port, &own).await?;
    let time = begin.elapsed();
    assert!(time > Duration::from_secs(1), "a place after {time:?}");
    assert!(time < WAIT_LIMIT, "a place only after {time:?}");
    // Not a rollback: a join that still waits then succeeds.
    withdrawal.commit().await?;
    assert_joined(&infra, 0, "after the joins").await?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
