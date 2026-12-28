//! A request for work when there is none: how long it waits, what it costs, and what a stop does with it.

use std::time::{Duration, Instant};

use super::{AT_ONCE, HOLD, Site, assert_held, assert_no_work, said};
use crate::TestResult;
use crate::running_infra::{Answer, assert_no_secret, guard};

/// Less than a second for the connection and the answer, and some more for a busy computer.
const SLACK: Duration = Duration::from_secs(4);
/// More than the 10 connections that the Server has to its database.
const AGENTS: usize = 12;
/// Connections of the Server in a transaction or in a question, without the one that asks here and without PostgreSQL's own
/// work, for example an autovacuum.
const BUSY: &str = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
    AND pid <> pg_backend_pid() AND state <> 'idle' AND backend_type = 'client backend'";

#[tokio::test]
async fn container_a_request_without_work_waits_60_s() -> TestResult {
    let mut site = Site::start("no_work").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let begin = Instant::now();
    let answer = Answer::read(&said(site.begin_work(&shown).await?).await?)?;
    let time = begin.elapsed();
    assert_no_work(&answer, false)?;
    let is_held = time >= HOLD && time < HOLD + SLACK;
    assert!(is_held, "the answer came after {time:?}");
    // Then the Agent asks again, and waits again.
    let mut again = site.begin_work(&shown).await?;
    assert_held([&mut again], AT_ONCE).await?;
    drop(again);
    site.stop().await
}

#[tokio::test]
async fn container_waiting_agents_hold_no_database_connection() -> TestResult {
    let mut site = Site::start("waiting_agents").await?;
    let mut waiting = Vec::new();
    for number in 1..=AGENTS {
        let agent = site.join(&format!("web-{number}")).await?;
        waiting.push(site.begin_work(&agent.shown()?).await?);
    }
    assert_held(&mut waiting, Duration::from_secs(2)).await?;
    let busy = site.infra.database.number(BUSY).await?;
    assert_eq!(busy, 0, "connections to the database in use");
    let begin = Instant::now();
    let list = site.browser.get("/api/v1/machines").await?;
    assert_eq!(list.status, 200, "the interface beside waiting Agents");
    site.join("web-13").await?;
    let time = begin.elapsed();
    assert!(time < AT_ONCE, "the list and a join needed {time:?}");
    assert_held(&mut waiting, Duration::from_millis(20)).await?;
    for stream in waiting {
        assert_no_work(&Answer::read(&said(stream).await?)?, false)?;
    }
    site.stop().await
}

/// With more than one thread, because the test waits for the end of the program while the request waits.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_stop_does_not_wait_for_an_agent() -> TestResult {
    let mut site = Site::start("stop_and_work").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let mut waiting = site.begin_work(&shown).await?;
    assert_held([&mut waiting], AT_ONCE / 5).await?;
    let begin = Instant::now();
    let log = site.infra.stop_program()?;
    let time = begin.elapsed();
    // The limit for all requests that still run is 5 s, and this one must not use it.
    assert!(time < AT_ONCE / 2, "stopped after {time:?}");
    assert!(log.contains("Infra stopped"), "no clean stop");
    assert!(!log.contains("a request did not end in time"));
    assert_no_secret(&log, &site.secrets, &site.infra.master_key)?;
    let answer = said(waiting).await?;
    assert_eq!(answer, "", "an answer without work before its time");

    site.infra.start_again().await?;
    let mut again = site.begin_work(&shown).await?;
    assert_held([&mut again], AT_ONCE / 5).await?;
    drop(again);
    guard::check(&site.infra.database.pool).await?;
    site.stop().await
}
