//! An Agent that somebody revoked while it runs: it says so one time, tries again with growing waits, and changes nothing.

use std::time::{Duration, Instant};

use tokio::time::sleep;

use super::process::Running;
use super::{Identity, joined_machine_with};
use crate::TestResult;
use crate::machine_container::UBUNTU;
use crate::running_infra::Infra;

const SAID: &str =
    "Somebody revoked this Agent in Infra. The README of Infra says how to join again.";
/// The held request can wait for 60 s more, and then the first waits follow.
const REFUSALS_LIMIT: Duration = Duration::from_secs(100);
const REFUSALS: usize = 5;

/// The warnings of the Server about this Machine. It writes one for each refusal.
fn refusals(infra: &Infra, machine: &str) -> TestResult<usize> {
    let log = infra.log()?;
    let is_refusal = |line: &&str| line.contains("\"WARN\"") && line.contains(machine);
    Ok(log.lines().filter(is_refusal).count())
}

/// With more than one thread, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_revoked_agent_says_so_one_time_and_tries_again() -> TestResult {
    let (infra, mut browser, proof, machine) =
        joined_machine_with("revoked_agent", UBUNTU, "deb", &["dpkg", "--install"]).await?;
    let (_, port) = infra.agent_port.rsplit_once(':').ok_or("no port")?;
    let port = port.parse()?;
    let identity = Identity::read(&machine)?;
    let id = identity.text("machine_id")?;
    let agent = Running::start(&machine)?;
    agent.wait_for_held_request(port)?;
    assert_eq!(refusals(&infra, id)?, 0, "refused before the revocation");
    let lines = agent.log_lines(&identity)?;

    let address = format!("/api/v1/machines/{id}/identity");
    let answer = browser.send("DELETE", &address, &[&infra.url]).await?;
    assert_eq!(answer.status, 204, "{answer:?}");
    let begin = Instant::now();
    let mut times = Vec::new();
    while times.len() < REFUSALS {
        let is_in_time = begin.elapsed() < REFUSALS_LIMIT;
        assert!(is_in_time, "{} refusals: {}", times.len(), agent.log()?);
        if refusals(&infra, id)? > times.len() {
            times.push(Instant::now());
        }
        sleep(Duration::from_millis(20)).await;
    }
    // A real wait is a random time between half of the longest one and all of it. The test can see a refusal some time later.
    let mut half = Duration::from_millis(500);
    for (number, pair) in times.windows(2).enumerate() {
        let wait = pair[1] - pair[0];
        let is_long_enough = wait + Duration::from_millis(250) >= half;
        assert!(is_long_enough, "wait {number} is only {wait:?}");
        half *= 2;
    }
    agent.assert_is_there()?;
    let log = agent.log()?;
    assert_eq!(log.matches(SAID).count(), 1, "{log}");
    assert_eq!(agent.log_lines(&identity)?, lines + 1, "{log}");
    // Infra sends no command to a revoked Agent, so its file stays until a person joins the Machine again.
    let is_same = Identity::read(&machine)? == identity;
    assert!(is_same, "the identity changed");
    agent.stop()?;
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}
