//! Starts the Compose file of the installation and watches the traffic of the server. It runs only in CI.

mod captured_traffic;
mod compose_data;
#[expect(dead_code, reason = "the other test program uses the rest")]
mod pretend_data;

use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Output};
use std::thread::sleep;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use captured_traffic::{DATABASE_PORT, SOURCE_PORT, packets};
use compose_data::{DATA_FOLDER, DATA_SOURCE, assert_data_is_active, publish_data};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ADDRESS: &str = "127.0.0.1:8080";
const AGENT_ADDRESS: &str = "127.0.0.1:8443";
const PASSWORD: &str = "do-not-log-me/?#";
/// The same key as in `server/src/main/lock.rs`.
const LOCK_KEY: i64 = 0x494E_4652;
const COMPOSE_FILE: &str = "deploy/compose.yaml";

fn compose(arguments: &[&str]) -> TestResult<String> {
    docker_compose(
        &[COMPOSE_FILE, "server/tests/compose.watch.yaml"],
        arguments,
    )
}

fn docker_compose(files: &[&str], arguments: &[&str]) -> TestResult<String> {
    let output = run_compose(files, arguments)?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        return Err(format!("docker compose {arguments:?} failed:\n{text}{errors}").into());
    }
    Ok(text)
}

fn run_compose(files: &[&str], arguments: &[&str]) -> std::io::Result<Output> {
    compose_command(files, arguments).output()
}

/// 32 bytes in base64, the same in each call of this run.
/// Made at run time, because CodeQL refuses a secret in the code of a test too.
fn master_key() -> String {
    let run = format!("infra-test {}", std::process::id());
    STANDARD.encode(digest::digest(&digest::SHA256, run.as_bytes()))
}

fn compose_command(files: &[&str], arguments: &[&str]) -> Command {
    let mut command = Command::new("docker");
    command
        // A project name of its own, so that the test never removes the data of a real installation.
        .args(["compose", "--project-name", "infra-test"])
        .args(files.iter().flat_map(|file| ["--file", file]))
        .args(arguments)
        .env("INFRA_DATABASE_PASSWORD", PASSWORD)
        .env("INFRA_MASTER_KEY", master_key())
        .env("INFRA_DATA_SOURCE", DATA_SOURCE)
        .env("INFRA_TEST_DATA", DATA_FOLDER)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    command
}

/// Removes the containers and the volume, also after a failure.
struct Installation;

impl Drop for Installation {
    fn drop(&mut self) {
        // nextest shows this output only when the test fails.
        match compose(&["logs"]) {
            Ok(logs) => println!("{logs}"),
            Err(error) => println!("no logs: {error}"),
        }
        if let Err(error) = compose(&["down", "--volumes", "--remove-orphans"]) {
            println!("the containers are still there: {error}");
        }
    }
}

fn get(path: &str) -> TestResult<(u16, String)> {
    let mut stream = TcpStream::connect(ADDRESS)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {ADDRESS}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    let (head, body) = response.split_once("\r\n\r\n").ok_or("no HTTP response")?;
    let status = head.split(' ').nth(1).ok_or("no HTTP status")?.parse()?;
    Ok((status, body.to_owned()))
}

fn wait_until_ready() -> TestResult {
    let begin = Instant::now();
    loop {
        let answer = get("/readyz");
        if let Ok((200, body)) = &answer {
            assert_eq!(body, r#"{"status":"ready"}"#);
            return Ok(());
        }
        if begin.elapsed() > Duration::from_secs(60) {
            return Err(format!("not ready after 60 s: {answer:?}").into());
        }
        sleep(Duration::from_millis(500));
    }
}

/// The image must listen for Agents on each address of its container, or no Machine can join.
/// NOTE: Docker accepts a connection to a published port also when nobody listens behind it, so this needs an answer.
fn assert_agent_port_answers_with_tls() -> TestResult {
    let mut stream = TcpStream::connect(AGENT_ADDRESS)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n")?;
    let mut kind = [0];
    stream.read_exact(&mut kind)?;
    let alert = 21; // The content type of a TLS record that refuses, here a text without TLS.
    assert_eq!(kind, [alert]);
    Ok(())
}

fn assert_web_interface_opens() -> TestResult {
    let (status, page) = get("/")?;
    assert_eq!(status, 200);
    assert!(page.contains("content-security-policy"), "{page}");
    assert_eq!(get("/machines/x")?, (200, page.clone()));

    let script = page
        .split('"')
        .find(|text| text.starts_with("/_app/") && text.ends_with(".js"))
        .ok_or("the page has no script")?;
    assert_eq!(get(script)?.0, 200);
    assert_eq!(get("/_app/immutable/old.js")?.0, 404);
    // An unknown path gives the page with 200, so the status alone proves nothing here.
    let (status, theme) = get("/theme.js")?;
    assert_eq!(status, 200);
    assert!(theme.contains("infra-theme"), "{theme}");
    Ok(())
}

fn assert_migrations_ran_first() -> TestResult {
    let query = "SELECT count(*) FROM pg_namespace WHERE nspname = 'access'";
    assert_eq!(psql(query)?.trim(), "1");

    let log = server_log()?;
    let steps = [
        "the Server has the database lock",
        "database migrations start",
        "database migrations are applied",
        "Infra listens",
    ]
    .map(|step| log.find(step));
    assert!(steps[0].is_some() && steps.is_sorted(), "{log}");
    Ok(())
}

/// The sign-in page names this command, so it must work in the image as the page writes it.
fn assert_command_of_the_page_sets_a_password() -> TestResult {
    let state = || -> TestResult<serde_json::Value> {
        let (status, body) = get("/api/v1/sign-in-methods")?;
        assert_eq!(status, 200, "{body}");
        Ok(serde_json::from_str(&body)?)
    };
    assert_eq!(state()?["local_account"], "no_password");

    let texts = concat!(env!("CARGO_MANIFEST_DIR"), "/../web/src/lib/text.ts");
    let texts = std::fs::read_to_string(texts)?;
    let in_compose = format!("docker compose -f {COMPOSE_FILE} exec server ");
    let command = texts
        .split(['\'', '"', '`'])
        .find_map(|text| text.strip_prefix(&in_compose))
        .ok_or("text.ts has no command for Compose")?;
    assert!(command.ends_with(" set-password"), "{command}");
    let mut arguments = vec!["exec", "-T", "server"];
    arguments.extend(command.split(' '));
    let files = [COMPOSE_FILE, "server/tests/compose.watch.yaml"];
    let output = run_compose(&files, &arguments)?;
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{said}");
    // NOTE: no message shows the standard output, because CodeQL refuses a secret in the output of a test too.
    let shown = String::from_utf8_lossy(&output.stdout);
    let has_only_the_password = shown.trim_end().len() == 26 && shown.lines().count() == 1;
    assert!(has_only_the_password, "the standard output");
    assert!(said.contains("administrator"), "{said}");
    assert_eq!(state()?["local_account"], "on");
    let is_logged = server_log()?.contains(shown.trim_end());
    assert!(!is_logged, "the log has the password");
    Ok(())
}

fn psql(query: &str) -> TestResult<String> {
    let psql = ["psql", "--username=infra", "--tuples-only", "--no-align"];
    let mut arguments = vec!["exec", "-T", "db"];
    arguments.extend(psql);
    arguments.extend(["--command", query]);
    compose(&arguments)
}

fn server_log() -> TestResult<String> {
    compose(&["logs", "--no-log-prefix", "server"])
}

fn wait_for_log(text: &str) -> TestResult {
    let begin = Instant::now();
    while !server_log()?.contains(text) {
        if begin.elapsed() > Duration::from_secs(60) {
            return Err(format!("the log does not say: {text}").into());
        }
        sleep(Duration::from_millis(500));
    }
    Ok(())
}

fn assert_second_server_is_refused() -> TestResult {
    let second = run_compose(
        &[COMPOSE_FILE, "server/tests/compose.watch.yaml"],
        &["exec", "-T", "server", "/infra-server"],
    )?;
    let log = String::from_utf8_lossy(&second.stdout);
    assert_eq!(second.status.code(), Some(1), "{log}");
    assert!(
        log.contains("another Infra Server holds the database lock"),
        "{log}"
    );
    assert!(!log.contains("database migrations"), "{log}");
    assert!(!log.contains(PASSWORD), "{log}");
    assert_eq!(get("/readyz")?.0, 200, "the first Server still runs");
    Ok(())
}

/// PostgreSQL can keep a session whose connection is gone. The Server waits for the end of its own old one.
fn assert_server_waits_for_its_lost_session() -> TestResult {
    let session = psql("SELECT pid FROM pg_locks WHERE locktype = 'advisory'")?;
    let signal = |name: &str| {
        let command = format!("kill -{name} {}", session.trim());
        compose(&["exec", "-T", "db", "bash", "-c", &command])
    };
    signal("STOP")?;
    let waits = wait_for_log("the lost session still holds it");
    let without_lock = get("/readyz");
    signal("CONT")?;
    waits?;
    let (status, body) = without_lock?;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("does not have the database lock"), "{body}");
    wait_until_ready()?;
    assert!(!server_log()?.contains("another Infra Server"));
    Ok(())
}

/// Ends the session of the Server, and takes the lock before the Server can take it again.
fn assert_server_stops_when_another_has_the_lock() -> TestResult {
    psql(&format!(
        "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory'; \
         SELECT pg_advisory_lock({LOCK_KEY}); SELECT pg_sleep(10)"
    ))?;
    wait_for_log("another Infra Server holds the database lock")?;
    // The container engine starts the Server again, and the lock is free now.
    wait_until_ready()
}

/// Each line is JSON, and no line has the password.
fn assert_log_is_json() -> TestResult {
    let log = server_log()?;
    assert!(!log.is_empty());
    for line in log.lines() {
        serde_json::from_str::<serde_json::Value>(line)
            .map_err(|error| format!("{error}: {line}"))?;
    }
    assert!(!log.contains(PASSWORD), "{log}");
    assert!(!log.contains(&master_key()), "the log has the master key");
    Ok(())
}

/// The Compose file is the only place for the settings of an installation, and it has no licence or address of Veltide.
fn assert_settings_name_no_licence() -> TestResult {
    let config = compose(&["config", "--format", "json"])?;
    let config: serde_json::Value = serde_json::from_str(&config)?;
    let settings = config["services"]["server"]["environment"]
        .as_object()
        .ok_or("the Server has no settings")?;
    let names: Vec<_> = settings.keys().collect();
    let expected = [
        "DATABASE_URL",
        "INFRA_AGENT_ADDRESS",
        "INFRA_DATA_SOURCE",
        "INFRA_MASTER_KEY",
        "INFRA_URL",
        "PGPASSWORD",
    ];
    assert_eq!(names, expected);
    // NOTE: no message shows the value, because CodeQL refuses a secret in the output of a test too.
    let passes_the_key_on = settings["INFRA_MASTER_KEY"] == master_key();
    assert!(passes_the_key_on, "the Server gets another master key");
    assert_eq!(settings["DATABASE_URL"], "postgres://infra@db:5432/infra");
    // Empty, so the command of a new proof has the host of `INFRA_URL` and the port that the Compose file publishes.
    assert_eq!(settings["INFRA_AGENT_ADDRESS"], "");
    // The address that the Compose file publishes, so that the sign-in works directly after the start.
    assert_eq!(settings["INFRA_URL"], "http://127.0.0.1:8080");
    Ok(())
}

fn assert_ready_follows_the_database() -> TestResult {
    compose(&["stop", "db"])?;
    let begin = Instant::now();
    let (status, body) = get("/readyz")?;
    assert!(
        begin.elapsed() < Duration::from_secs(3),
        "{:?}",
        begin.elapsed()
    );
    assert_eq!(status, 503);
    assert!(body.contains(r#""code":"not_ready""#), "{body}");
    assert_eq!(get("/healthz")?.0, 200);

    let log = server_log()?;
    let warning = log
        .lines()
        .find(|line| line.contains("the database does not answer"))
        .ok_or("the log does not say that the database is away")?;
    let warning: serde_json::Value = serde_json::from_str(warning)?;
    assert_ne!(warning["cause"].as_str().unwrap_or_default(), "");
    assert!(!log.contains(PASSWORD), "{log}");

    // NOTE: Only some CI runs of the product Fixes showed this lookup at the name server of the host, so this asks in each run.
    let ask = "while nslookup db; do sleep 0.2; done";
    compose(&["exec", "-T", "watch", "timeout", "20", "sh", "-c", ask])?;

    compose(&["start", "db"])?;
    wait_until_ready()?;
    wait_until_lock_is_held()
}

/// A stopped database forgets its locks. `/readyz` can be ready for some seconds before the Server sees that.
fn wait_until_lock_is_held() -> TestResult {
    let begin = Instant::now();
    while psql("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")?.trim() != "1" {
        if begin.elapsed() > Duration::from_secs(60) {
            return Err("the Server did not take its lock again".into());
        }
        sleep(Duration::from_millis(500));
    }
    Ok(())
}

/// The server must not wait for a client that never completes its request, until the engine kills it.
fn assert_stops_cleanly() -> TestResult {
    let mut unfinished = TcpStream::connect(ADDRESS)?;
    unfinished.write_all(b"GET /healthz HTTP/1.1\r\n")?;
    compose(&["stop", "server"])?;
    let state = compose(&["ps", "--all", "--format", "{{.ExitCode}}", "server"])?;
    assert_eq!(state.trim(), "0");
    let log = server_log()?;
    assert!(log.contains("Infra stopped"), "{log}");
    Ok(())
}

fn assert_only_expected_traffic() -> TestResult {
    let capture = compose(&["logs", "--no-log-prefix", "watch"])?;
    let packets = packets(&capture).ok_or_else(|| format!("unknown packet in:\n{capture}"))?;
    // Without the database connection in it, the capture did not work and proves nothing.
    assert!(
        packets.iter().any(|packet| packet.port == DATABASE_PORT),
        "{capture}"
    );
    assert!(
        packets.iter().any(|packet| packet.port == SOURCE_PORT),
        "{capture}"
    );
    for packet in packets {
        assert!(packet.is_expected(), "{packet:?}\n{capture}");
    }
    assert!(!capture.to_lowercase().contains("veltide"), "{capture}");
    Ok(())
}

#[test]
fn container_compose_starts_infra() -> TestResult {
    let _installation = Installation;
    publish_data()?;
    compose(&["up", "--build", "--detach"])?;
    wait_until_ready()?;
    assert_data_is_active()?;
    assert_agent_port_answers_with_tls()?;
    assert_web_interface_opens()?;
    assert_migrations_ran_first()?;
    assert_settings_name_no_licence()?;
    assert_command_of_the_page_sets_a_password()?;
    assert_second_server_is_refused()?;
    assert_server_waits_for_its_lost_session()?;
    assert_ready_follows_the_database()?;
    assert_second_server_is_refused()?;
    assert_server_stops_when_another_has_the_lock()?;
    assert_stops_cleanly()?;
    assert_log_is_json()?;
    assert_only_expected_traffic()
}

/// The other test replaces the ports, so this one reads the file that an Admin uses.
#[test]
fn container_compose_publishes_the_interface_here_and_the_agent_port_everywhere() -> TestResult {
    let config = docker_compose(&[COMPOSE_FILE], &["config", "--format", "json"])?;
    let config: serde_json::Value = serde_json::from_str(&config)?;
    let ports = config["services"]["server"]["ports"]
        .as_array()
        .ok_or("the server has no port")?;
    let mut published: Vec<_> = ports
        .iter()
        .map(|one| {
            let (published, host) = (one["published"].as_str(), one["host_ip"].as_str());
            (published, host, one["target"].as_u64())
        })
        .collect();
    published.sort_unstable();
    // Other Machines must reach the Agent port. It has TLS and answers only Agents.
    let expected = [
        (Some("8080"), Some("127.0.0.1"), Some(8080)),
        (Some("8443"), None, Some(8443)),
    ];
    assert_eq!(published, expected);
    assert!(config["services"]["db"]["ports"].is_null());
    Ok(())
}

/// Each Agent keeps a connection open, and Docker can give a container only 1,024 files.
#[test]
fn container_compose_gives_the_server_files_for_many_agents() -> TestResult {
    let config = docker_compose(&[COMPOSE_FILE], &["config", "--format", "json"])?;
    let config: serde_json::Value = serde_json::from_str(&config)?;
    let limit = &config["services"]["server"]["ulimits"]["nofile"];
    // One number is for both limits.
    let soft = limit.as_u64().or_else(|| limit["soft"].as_u64());
    assert_eq!(soft, Some(65536), "{limit}");
    Ok(())
}

/// Behind a proxy, Infra refuses each sign-in when the address of the operator does not arrive.
#[test]
fn container_compose_passes_the_address_of_infra_on() -> TestResult {
    let (address, agent_address) = ("https://infra.example", "agents.example:9443");
    let output = compose_command(&[COMPOSE_FILE], &["config", "--format", "json"])
        .env("INFRA_URL", address)
        .env("INFRA_AGENT_ADDRESS", agent_address)
        .output()?;
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "no configuration: {errors}");
    let config: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let settings = &config["services"]["server"]["environment"];
    assert_eq!(settings["INFRA_URL"], address);
    assert_eq!(settings["INFRA_AGENT_ADDRESS"], agent_address);
    Ok(())
}

/// A default key would be the same in each installation, and Infra with no key would stop only after the build.
#[test]
fn container_compose_stops_without_a_master_key() -> TestResult {
    let mut config = compose_command(&[COMPOSE_FILE], &["config"]);
    // Empty, because a file `deploy/.env` can have a key, and the environment comes first.
    let output = config.env("INFRA_MASTER_KEY", "").output()?;
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "a configuration without a key");
    assert!(errors.contains("INFRA_MASTER_KEY"), "{errors}");
    Ok(())
}
