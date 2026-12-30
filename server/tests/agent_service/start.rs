//! Starts of the Agent that must fail: `run` without a good identity, and a second Agent on one Machine.

use std::time::{Duration, Instant};

use serde_json::json;

use super::process::Running;
use super::{COUNTED, Identity, joined_machine};
use crate::TestResult;
use crate::machine_container::{FOLDER, IDENTITY, Machine, UBUNTU, new_proof};
use crate::running_infra::Infra;

/// Without the limit, an Agent that starts all the same would hold the test.
const RUN: [&str; 4] = ["timeout", "20", "infra-agent", "run"];
const OTHER_AGENT: &str = "Another infra-agent runs on this Machine now";
const JOINED_BEFORE: &str = "This Machine joined Infra before";
const START_COMMAND: &str = "sudo systemctl enable --now infra-agent";
const STOP_COMMAND: &str = "sudo systemctl stop infra-agent";

/// `run` stops with a message that names the file.
fn assert_does_not_run(machine: &Machine, name: &str, user: &str) -> TestResult {
    let (code, said) = machine.attempt(user, &RUN)?;
    let has_key = said.contains("PRIVATE KEY");
    assert!(!has_key, "{name}: the Agent showed the private key");
    assert_eq!(code, Some(1), "{name}: {said}");
    assert!(said.contains(IDENTITY), "{name}: {said}");
    Ok(())
}

/// With more than one thread in each test here, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_run_stops_without_a_good_identity() -> TestResult {
    let (infra, proof, machine) = joined_machine("no_good_identity").await?;
    let good = Identity::read(&machine)?;
    let text = good.0.to_string();
    let with = |field: &str, value: serde_json::Value| {
        let mut changed = good.0.clone();
        changed[field] = value;
        changed.to_string()
    };
    let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    for (name, content) in [
        ("an empty file", String::new()),
        ("half of the file", text[..text.len() / 2].to_owned()),
        ("another format", with("format_version", json!(2))),
        ("an unknown field", with("later", json!(true))),
        ("no address", with("address", json!("no address"))),
        ("no certificate", with("certificate", json!("no PEM"))),
        (
            "another key",
            with("private_key", json!(other_key.serialize_pem())),
        ),
    ] {
        machine.write(IDENTITY, &content)?;
        assert_does_not_run(&machine, name, "root")?;
        let is_same = machine.say(&["cat", IDENTITY])? == content;
        assert!(is_same, "{name}: the Agent changed the file");
    }
    machine.write(IDENTITY, &text)?;
    assert_does_not_run(&machine, "without root", "1000:1000")?;
    machine.say(&["rm", IDENTITY])?;
    assert_does_not_run(&machine, "no file", "root")?;
    machine.say(&["rmdir", FOLDER])?;
    assert_does_not_run(&machine, "no folder", "root")?;
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn container_only_one_agent_runs_on_a_machine() -> TestResult {
    let (infra, proof, machine) = joined_machine("one_agent").await?;
    let identity = Identity::read(&machine)?;
    let (_, port) = infra.agent_port.rsplit_once(':').ok_or("no port")?;
    let port = port.parse()?;
    let agent = Running::start(&machine)?;
    agent.wait_for_held_request(port)?;

    let (code, said) = machine.attempt("root", &RUN)?;
    assert_eq!(code, Some(1), "a second run: {said}");
    assert!(said.contains(OTHER_AGENT), "a second run: {said}");
    // A join beside a running Agent, also when somebody deleted the file: the Agent still has the old identity.
    for is_deleted in [false, true] {
        if is_deleted {
            machine.say(&["rm", IDENTITY])?;
        }
        let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
        assert_eq!(code, Some(1), "deleted: {is_deleted}: {said}");
        assert!(said.contains(OTHER_AGENT), "{is_deleted}: {said}");
        assert!(said.contains(STOP_COMMAND), "{is_deleted}: {said}");
        assert!(!said.contains(proof.as_str()));
    }
    assert_eq!(infra.database.number(COUNTED).await?, 1, "a second join");
    agent.assert_is_there()?;
    agent.stop()?;

    let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
    assert_eq!(code, Some(0), "after the stop: {said}");
    assert_eq!(infra.database.number(COUNTED).await?, 2);
    let is_new = Identity::read(&machine)? != identity;
    assert!(is_new, "the join gave the old identity");
    // The Agent does not run, and the file is there: the command that starts it helps, and no second join.
    let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
    assert_eq!(code, Some(1), "{said}");
    for part in [JOINED_BEFORE, IDENTITY, START_COMMAND, STOP_COMMAND] {
        assert!(said.contains(part), "no {part}: {said}");
    }
    assert_eq!(infra.database.number(COUNTED).await?, 2, "a third join");
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}

/// The lookup of a name can need a minute, and the command must end at its own limit of 10 s.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_join_ends_in_time_when_no_dns_server_answers() -> TestResult {
    let infra = Infra::start("silent_dns").await?;
    let (_, proof) = new_proof(&infra).await?;
    let machine = Machine::start(UBUNTU, "web-01", "deb", &["dpkg", "--install"])?;
    // An address for documents, which no computer has.
    let silent = "nameserver 192.0.2.1\noptions timeout:60 attempts:1\n";
    machine.write("/etc/resolv.conf", silent)?;
    let begin = Instant::now();
    let (code, said) = machine.join("root", "infra.example:8443", &proof)?;
    let time = begin.elapsed();
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("cannot connect to Infra"), "{said}");
    // Without a silent DNS server, the lookup fails at once, and this test proves nothing.
    assert!(time > Duration::from_secs(8), "it ended after {time:?}");
    assert!(time < Duration::from_secs(15), "it ended after {time:?}");
    assert!(!machine.has_identity()?);
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}
