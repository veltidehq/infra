//! The Agent port: how the Server proves itself, the limits for a connection that says nothing, and a stop.

use std::time::{Duration, Instant};

use rustls::version::{TLS12, TLS13};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use super::{
    ask_to_join, assert_joined, authority, delay, join, join_refusal, wait_for_delayed_write,
};
use crate::history::entries;
use crate::joining::new_proof;
use crate::pretend_agent::{
    JOIN, Joined, PretendAgent, SERVER_NAME, ask, chain, connect, connect_with,
};
use crate::running_infra::{Infra, assert_no_secret, guard};
use crate::{TestResult, refused, secrets, signed_in_browser};

/// From the accept to the last byte of one connection.
const CONNECTION_LIMIT: Duration = Duration::from_secs(10);
const CONNECTIONS: usize = 100;

/// Checks the certificate that the Server shows now. Gives its public key.
async fn assert_proves_the_server(infra: &Infra) -> TestResult<Vec<u8>> {
    let authority = authority(infra).await?;
    // NOTE: this also proves the key, the chain, the use and the name, because the library refuses each other Server.
    let stream = connect(&infra.agent_port, &authority).await?;
    let shown = chain(&stream)?;
    let has_the_authority = shown.iter().any(|one| **one == *authority);
    assert!(has_the_authority, "the Agent finds no authority to compare");
    let own = shown.first().ok_or("no certificate")?;
    let (_, own) = parse_x509_certificate(own)?;
    let (_, authority) = parse_x509_certificate(&authority)?;
    let names = own.subject_alternative_name()?.ok_or("no name")?;
    let expected = [GeneralName::DNSName(SERVER_NAME)];
    assert_eq!(names.value.general_names, expected);
    let uses = own.extended_key_usage()?.ok_or("no use")?.value;
    assert!(
        uses.server_auth && !uses.client_auth && !uses.any,
        "{uses:?}"
    );
    assert!(!own.is_ca(), "the Server shows its authority as its own");
    // A wrong clock of a Machine cuts nothing off.
    assert_eq!(own.validity(), authority.validity());
    let public_key = own.public_key().subject_public_key.data.to_vec();
    let of_the_authority = &authority.public_key().subject_public_key.data;
    assert!(public_key != **of_the_authority, "the key of the authority");
    Ok(public_key)
}

#[tokio::test]
async fn container_the_agent_port_proves_the_server_with_tls_1_3() -> TestResult {
    let mut infra = Infra::start("proves_itself").await?;
    let first = assert_proves_the_server(&infra).await?;
    let own = authority(&infra).await?;
    connect_with(&infra.agent_port, &own, &TLS13).await?;
    let older = connect_with(&infra.agent_port, &own, &TLS12).await;
    assert!(older.is_err(), "the port speaks TLS 1.2");

    let mut plain = TcpStream::connect(&infra.agent_port).await?;
    plain
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: infra\r\n\r\n")
        .await?;
    let said = read_until_end(&mut plain).await?;
    let is_http = said.starts_with(b"HTTP/");
    assert!(!is_http, "the port answers without TLS");

    // The key is only in memory, so each start has another one, and the authority stays.
    infra.stop_program()?;
    infra.start_again().await?;
    assert_ne!(assert_proves_the_server(&infra).await?, first);
    assert!(authority(&infra).await? == own, "another authority");
    let key = [infra.master_key.clone()];
    infra.stop_without_a_secret_in_the_log(&key).await
}

/// What the other side sent until it closed the connection. A reset is an end too.
async fn read_until_end(stream: &mut (impl AsyncRead + Unpin)) -> TestResult<Vec<u8>> {
    let mut said = Vec::new();
    // NOTE: the answer has all that came before a reset.
    let _ = timeout(2 * CONNECTION_LIMIT, stream.read_to_end(&mut said)).await?;
    Ok(said)
}

/// Sends the parts, waits for the end of the connection, and checks the time since `begin`.
async fn assert_ends_in_time(
    name: &str,
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    begin: Instant,
    text: &str,
) -> TestResult {
    stream.write_all(text.as_bytes()).await?;
    stream.flush().await?;
    read_until_end(&mut stream).await?;
    let time = begin.elapsed();
    let is_in_time = time > CONNECTION_LIMIT / 2 && time < CONNECTION_LIMIT * 5 / 4;
    assert!(is_in_time, "{name}: it ended after {time:?}");
    Ok(())
}

/// One byte each 0.2 s never lets the connection rest. Ends when the other side takes no more.
async fn assert_a_slow_request_ends_in_time(infra: &Infra, authority: &[u8]) -> TestResult {
    let begin = Instant::now();
    let mut stream = connect(&infra.agent_port, authority).await?;
    let head = format!("POST {JOIN} HTTP/1.1\r\nHost: infra\r\nContent-Length: 9000\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    while stream.write_all(b"x").await.is_ok() && stream.flush().await.is_ok() {
        let time = begin.elapsed();
        assert!(time < CONNECTION_LIMIT * 5 / 4, "still open after {time:?}");
        sleep(Duration::from_millis(200)).await;
    }
    let time = begin.elapsed();
    assert!(time > CONNECTION_LIMIT / 2, "it ended after {time:?}");
    Ok(())
}

#[tokio::test]
async fn container_a_silent_agent_connection_ends_in_time() -> TestResult {
    let infra = Infra::start("silent_agent").await?;
    let authority = authority(&infra).await?;
    let port = &infra.agent_port;
    let half_a_head = format!("POST {JOIN} HTTP/1.1\r\nHost: inf");
    let half_a_body =
        format!("POST {JOIN} HTTP/1.1\r\nHost: infra\r\nContent-Length: 900\r\n\r\n{{");
    let begin = Instant::now();
    let ends = async |name, text| {
        let stream = connect(port, &authority).await?;
        assert_ends_in_time(name, stream, begin, text).await
    };
    let without_tls = async {
        let stream = TcpStream::connect(port).await?;
        assert_ends_in_time("no TLS", stream, begin, "").await
    };
    let (without_tls, silent, head, body, slow) = tokio::join!(
        without_tls,
        ends("no request", ""),
        ends("half a head", half_a_head.as_str()),
        ends("half a body", half_a_body.as_str()),
        assert_a_slow_request_ends_in_time(&infra, &authority),
    );
    for ended in [without_tls, silent, head, body, slow] {
        ended?;
    }
    let key = [infra.master_key.clone()];
    infra.stop_without_a_secret_in_the_log(&key).await
}

async fn silent_clients(infra: &Infra) -> TestResult<Vec<TcpStream>> {
    let mut clients = Vec::new();
    for _ in 0..CONNECTIONS {
        clients.push(TcpStream::connect(&infra.agent_port).await?);
    }
    Ok(clients)
}

#[tokio::test]
async fn container_a_join_works_after_100_silent_clients() -> TestResult {
    let infra = Infra::start("silent_clients").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;

    // Each place is taken, so the join waits until the first silent client loses its place.
    let begin = Instant::now();
    let clients = silent_clients(&infra).await?;
    let (joined, web) = tokio::join!(join(&infra, &proof.token, "web-01"), browser.get("/readyz"));
    let time = begin.elapsed();
    let (agent, _) = joined?;
    let has_waited = time > CONNECTION_LIMIT / 2 && time < CONNECTION_LIMIT * 5 / 4;
    assert!(has_waited, "the join ended after {time:?}");
    assert_eq!(web?.status, 200, "the port for browsers");
    drop(clients);

    // A client that leaves gives its place back at once.
    let begin = Instant::now();
    let mut clients = silent_clients(&infra).await?;
    clients.truncate(CONNECTIONS / 2);
    join(&infra, &proof.token, "web-02").await?;
    let time = begin.elapsed();
    assert!(time < CONNECTION_LIMIT / 2, "the join ended after {time:?}");
    assert_joined(&infra, 2, "beside silent clients").await?;

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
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

    delay(&infra, "INSERT ON machines.machines", 1.5).await?;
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
    drop((without_tls, silent, half));

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    assert_no_secret(&log, &secrets, &infra.master_key)?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}

const WITHDRAW: &str = "UPDATE machines.join_proofs SET withdrawn_at = now() WHERE id = $1";
const WAITING: &str = "SELECT count(*) FROM pg_stat_activity
    WHERE datname = current_database() AND wait_event_type = 'Lock'";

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
    let begin = Instant::now();
    while infra.database.number(WAITING).await? == 0 {
        assert!(begin.elapsed() < CONNECTION_LIMIT, "no join waits");
        sleep(Duration::from_millis(5)).await;
    }
    let ends = tokio::spawn(async move {
        sleep(Duration::from_millis(500)).await;
        withdrawal.commit().await
    });
    let log = infra.stop_program()?;
    ends.await??;
    let answer = running.await??;
    assert_eq!(join_refusal(&answer), refused(403, "proof_withdrawn"));
    let entries = entries(&infra).await?;
    let expected = "machine_joined agent refused proof_withdrawn";
    assert_eq!(entries.last().map(String::as_str), Some(expected));

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    assert_no_secret(&log, &secrets, &infra.master_key)?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}

/// A Server without its Agent port must not look healthy.
#[tokio::test]
async fn container_an_agent_port_that_is_taken_stops_the_start() -> TestResult {
    let mut infra = Infra::start("taken_port").await?;
    infra.stop_program()?;
    let other = TcpListener::bind(&infra.agent_port).await?;
    let started = infra.start_again().await;
    let error = started.err().ok_or("the Server started without its port")?;
    assert!(error.to_string().contains("exit status: 1"), "{error}");
    let log = infra.log()?;
    assert!(log.contains("INFRA_AGENT_LISTEN"), "{log}");
    drop(other);
    infra.start_again().await?;
    let answer = ask_to_join(&infra, &json!({})).await?;
    assert_eq!(answer.status, 400, "the port is not open: {answer:?}");
    let key = [infra.master_key.clone()];
    infra.stop_without_a_secret_in_the_log(&key).await
}
