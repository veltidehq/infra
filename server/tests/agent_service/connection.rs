//! The Agent and the real Server: only outbound connections, a certificate that ended, and a Server that is away.

use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::time::timeout;
use x509_parser::parse_x509_certificate;

use super::process::Running;
use super::{COUNTED, Identity, joined_machine};
use crate::TestResult;
use crate::machine_container::{FOLDER, IDENTITY};
use crate::running_infra::Infra;
use crate::signer::{Fields, Signer};

/// More than the 60 s of a held request, with the wait before the next one.
const NEXT_REQUEST: Duration = Duration::from_secs(75);
/// The first longest wait. Each further failure in a row doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const TRIES: usize = 5;

fn port(infra: &Infra) -> TestResult<u16> {
    let (_, port) = infra.agent_port.rsplit_once(':').ok_or("no port")?;
    Ok(port.parse()?)
}

/// With more than one thread in each test here, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_joined_agent_only_connects_out() -> TestResult {
    let (infra, proof, machine) = joined_machine("only_connects_out").await?;
    let port = port(&infra)?;
    let identity = Identity::read(&machine)?;
    let agent = Running::start(&machine)?;
    // The Server holds only a request with a good certificate, so this also proves both sides of the TLS.
    let first = agent.wait_for_held_request(port)?;
    // After the answer without work, the Agent asks again on a new connection.
    let second = agent.wait_for_connection(port, Some(&first), NEXT_REQUEST)?;
    agent.assert_keeps(&second, Duration::from_secs(3))?;
    let lines = agent.log_lines(&identity)?;
    // One for the connection and one for the first report.
    assert_eq!(lines, 2, "{}", agent.log()?);
    // Else the first connection ended without the answer, which also gives a second one.
    let log = agent.log()?;
    assert!(log.contains("the Agent is connected to Infra"), "{log}");
    assert!(!log.contains("is not connected"), "{log}");
    let is_same = Identity::read(&machine)? == identity;
    assert!(is_same, "the identity changed");
    agent.stop()?;
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn container_an_expired_agent_renews_and_goes_on() -> TestResult {
    let (infra, proof, machine) = joined_machine("expired_agent").await?;
    let port = port(&infra)?;
    let joined = Identity::read(&machine)?;
    // As after a time of more than 90 days in which the Machine was off.
    let fields = Fields::of_an_expired_agent(joined.id(&infra).await?, 1)?;
    let ended = Signer::of(&infra).await?.sign(&fields, &joined.key()?)?;
    let expired = joined.with(&ended);
    machine.write(IDENTITY, &expired.0.to_string())?;

    let agent = Running::start(&machine)?;
    let begin = Instant::now();
    let renewed = loop {
        agent.assert_is_there()?;
        // Each read has a whole file, because the Agent never writes into this one.
        let now = Identity::read(&machine)?;
        if now != expired {
            break now;
        }
        let log = agent.log()?;
        assert!(begin.elapsed() < Duration::from_secs(20), "{log}");
    };
    agent.wait_for_held_request(port)?;
    let certificate = renewed.certificate()?;
    let is_only_the_certificate = expired.with(&certificate) == renewed;
    assert!(is_only_the_certificate, "another field changed");
    let (_, new) = parse_x509_certificate(&certificate)?;
    let (_, old) = parse_x509_certificate(&ended)?;
    assert!(new.validity().is_valid(), "{:?}", new.validity());
    assert_eq!(new.subject(), old.subject(), "the identity");
    let names = |one: &x509_parser::certificate::X509Certificate<'_>| -> TestResult<String> {
        let names = one.subject_alternative_name()?.ok_or("no name")?;
        Ok(format!("{:?}", names.value.general_names))
    };
    assert_eq!(names(&new)?, names(&old)?, "the ID and the generation");
    assert_eq!(new.public_key().raw, old.public_key().raw, "the key");
    let modes = ["stat", "--format=%a %U %G", FOLDER, IDENTITY];
    assert_eq!(machine.say(&modes)?, "700 root root\n600 root root");
    let files = machine.say(&["ls", "-A", FOLDER])?;
    assert_eq!(files, "identity.json", "a file stays");
    assert_eq!(infra.database.number(COUNTED).await?, 1, "a second join");
    assert!(agent.log_lines(&renewed)? > 0, "no line about the renewal");

    // The saved certificate also works after a new start.
    agent.stop()?;
    let agent = Running::start(&machine)?;
    agent.wait_for_held_request(port)?;
    let is_same = Identity::read(&machine)? == renewed;
    assert!(is_same, "a second renewal");
    agent.stop()?;
    let secrets = [renewed.secrets()?, vec![proof]].concat();
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test(flavor = "multi_thread")]
async fn container_an_agent_waits_for_its_server() -> TestResult {
    let (mut infra, proof, machine) = joined_machine("server_away").await?;
    let port = port(&infra)?;
    let identity = Identity::read(&machine)?;
    // It also starts without the Server, and says so.
    infra.stop_program()?;
    let agent = Running::start(&machine)?;
    let begin = Instant::now();
    while agent.log_lines(&identity)? == 0 {
        assert!(begin.elapsed() < Duration::from_secs(20), "no line");
    }
    agent.assert_is_there()?;
    agent.stop()?;

    // The Server stops while it holds a request of the Agent.
    infra.start_again().await?;
    let agent = Running::start(&machine)?;
    agent.wait_for_held_request(port)?;
    let before = agent.processor_time()?;
    infra.stop_program()?;
    // Somebody listens at the address of the Server and ends each connection, so the test sees each try.
    let listener = TcpListener::bind(&infra.agent_port).await?;
    let mut tries = Vec::new();
    let mut lines = 0;
    while tries.len() < TRIES {
        let (stream, _) = timeout(Duration::from_secs(40), listener.accept()).await??;
        drop(stream);
        tries.push(Instant::now());
        if tries.len() == 3 {
            lines = agent.log_lines(&identity)?;
        }
    }
    // A real wait is a random time between half of the longest one and all of it. Some milliseconds are the clock.
    let mut half = FIRST_WAIT / 2;
    for (number, pair) in tries.windows(2).enumerate() {
        let wait = pair[1] - pair[0];
        let is_long_enough = wait + Duration::from_millis(50) >= half;
        assert!(is_long_enough, "wait {number} is only {wait:?}");
        half *= 2;
    }
    // One or two failures came before the first try that the test sees, so these waits have at most 4, 8, 16 and 32 s.
    let total = tries[TRIES - 1] - tries[0];
    assert!(total < Duration::from_secs(65), "all waits: {total:?}");
    // One line for the cause, and not one for each try.
    assert!(lines > 1, "the log does not say that the Server went away");
    assert_eq!(agent.log_lines(&identity)?, lines, "{}", agent.log()?);
    let used = agent.processor_time()? - before;
    assert!(used < Duration::from_secs(1), "processor time: {used:?}");
    drop(listener);

    infra.start_again().await?;
    let connection = agent.wait_for_connection(port, None, Duration::from_secs(70))?;
    agent.assert_keeps(&connection, Duration::from_secs(3))?;
    let is_same = Identity::read(&machine)? == identity;
    assert!(is_same, "the identity changed");
    agent.stop()?;
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}
