//! A Machine that somebody cloned with its Agent: a new start is no conflict, and two Agents with one identity are one.

use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::time::sleep;

use super::process::Running;
use super::{Identity, joined_machine_with};
use crate::TestResult;
use crate::machine_container::{FOLDER, IDENTITY, Machine, UBUNTU};
use crate::running_infra::{Browser, Infra};

const INSTALL: [&str; 2] = ["dpkg", "--install"];
const SAID: &str = "Two Agents use this identity, so Infra accepts nothing from them. The README of Infra says how to join again.";
const CONFLICTS: &str = "SELECT count(*) FROM history.entries
    WHERE action = 'identity_conflict' AND person = 'infra' AND machine_id IS NOT NULL";
/// A held request of the first Agent ends after 60 s. Then it has at most 60 s and one more wait of 64 s until the conflict,
/// and the second Agent can have a held request of 60 s at that time.
const BOTH_KNOW_IT: Duration = Duration::from_secs(270);

async fn listed(browser: &mut Browser) -> TestResult<Value> {
    let list = browser.get("/api/v1/machines").await?.json()?;
    let machines = list["machines"].as_array().ok_or("no list")?;
    assert_eq!(machines.len(), 1, "a clone is no second Machine: {list}");
    Ok(machines[0].clone())
}

async fn is_in_conflict(infra: &Infra, browser: &mut Browser) -> TestResult<bool> {
    let since = listed(browser).await?["conflict_since"].clone();
    let is_in_conflict = since.is_string();
    let entries = infra.database.number(CONFLICTS).await?;
    assert_eq!(entries, i64::from(is_in_conflict), "since {since}");
    Ok(is_in_conflict)
}

/// With more than one thread, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_two_agents_with_one_identity_are_a_conflict() -> TestResult {
    let (infra, mut browser, proof, machine) =
        joined_machine_with("cloned_agent", UBUNTU, "deb", &INSTALL).await?;
    let (_, port) = infra.agent_port.rsplit_once(':').ok_or("no port")?;
    let port = port.parse()?;
    let identity = Identity::read(&machine)?;

    // The same Agent two times, one after the other.
    let agent = Running::start(&machine)?;
    agent.wait_for_held_request(port)?;
    agent.stop()?;
    let agent = Running::start(&machine)?;
    agent.wait_for_held_request(port)?;
    assert!(!is_in_conflict(&infra, &mut browser).await?, "a new start");
    let log = agent.log()?;
    assert!(!log.contains("is not connected"), "{log}");

    let clone = Machine::start(UBUNTU, "web-01", "deb", &INSTALL)?;
    clone.say(&["mkdir", "-p", "-m", "700", FOLDER])?;
    clone.write(IDENTITY, &identity.0.to_string())?;
    clone.say(&["chmod", "600", IDENTITY])?;
    let second = Running::start(&clone)?;
    second.wait_for_held_request(port)?;
    // Infra refuses the first Agent only after its held request, so nobody knows the second one yet.
    assert!(!is_in_conflict(&infra, &mut browser).await?, "too early");

    let begin = Instant::now();
    for agent in [&agent, &second] {
        while !agent.log()?.contains(SAID) {
            let time = begin.elapsed();
            assert!(time < BOTH_KNOW_IT, "after {time:?}: {}", agent.log()?);
            sleep(Duration::from_millis(500)).await;
        }
    }
    assert!(is_in_conflict(&infra, &mut browser).await?, "no conflict");
    let found = listed(&mut browser).await?;
    // Both go on and try again, and each of them says it one time.
    sleep(Duration::from_secs(5)).await;
    for agent in [&agent, &second] {
        agent.assert_is_there()?;
        let log = agent.log()?;
        assert_eq!(log.matches(SAID).count(), 1, "{log}");
        agent.log_lines(&identity)?;
    }
    let later = listed(&mut browser).await?;
    assert_eq!(later["conflict_since"], found["conflict_since"]);
    assert_eq!(later["last_reported_at"], found["last_reported_at"]);

    // A new start does not help, because the conflict is on the identity.
    second.stop()?;
    let second = Running::start(&clone)?;
    let begin = Instant::now();
    while second.log()?.matches(SAID).count() < 2 {
        let time = begin.elapsed();
        assert!(time < Duration::from_secs(20), "after {time:?}");
        sleep(Duration::from_millis(200)).await;
    }
    assert!(is_in_conflict(&infra, &mut browser).await?);
    for machine in [&machine, &clone] {
        let is_same = Identity::read(machine)? == identity;
        assert!(is_same, "the identity changed");
    }
    second.stop()?;
    agent.stop()?;
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}
