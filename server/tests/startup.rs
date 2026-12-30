//! Starts the real program with a configuration or a database that is not usable.

mod agent_port_settings;
mod data_settings;
mod master_key;

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const PASSWORD: &str = "do-not-log-me";

/// A web folder that is good enough to pass the configuration check.
fn web_folder(test: &str) -> std::io::Result<PathBuf> {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    std::fs::create_dir_all(&folder)?;
    std::fs::write(folder.join("index.html"), "<h1>Infra</h1>")?;
    Ok(folder)
}

/// The master key of each start here, the same in each call of this run.
fn own_master_key() -> String {
    let run = format!("infra-test {}", std::process::id());
    STANDARD.encode(digest::digest(&digest::SHA256, run.as_bytes()))
}

/// Fails when the program showed the password or its master key.
fn assert_no_secret(said: &str) {
    assert!(!said.contains(PASSWORD), "{said}");
    let has_key = said.contains(own_master_key().trim_end_matches('='));
    // No output in this message, because CodeQL refuses a secret in the output of a test too.
    assert!(!has_key, "the output has the master key");
}

/// The Server with each setting that it needs, also a master key. `None` leaves the database setting out.
fn program(database_url: Option<&str>, web: &Path) -> Command {
    let mut program = Command::new(env!("CARGO_BIN_EXE_infra-server"));
    program
        .env_clear()
        .env("INFRA_LISTEN", "127.0.0.1:0")
        // Never the default, because tests run together.
        .env("INFRA_AGENT_LISTEN", "127.0.0.1:0")
        // Shows each line that the program itself can write, so that none of them has a secret.
        .env("RUST_LOG", "info,infra_server=trace")
        .env("INFRA_MASTER_KEY", own_master_key())
        // No test loads data from the internet.
        .env("INFRA_DATA_SOURCE", "http://127.0.0.1:1/latest.json")
        .env("INFRA_DATA_DIR", web.join("data"))
        .env("INFRA_GRYPE", env!("CARGO_BIN_EXE_infra-server"))
        .env("INFRA_WEB_DIR", web);
    if let Some(url) = database_url {
        program.env("DATABASE_URL", url);
    }
    program
}

fn start(database_url: Option<&str>, web: &Path) -> std::io::Result<Output> {
    program(database_url, web).output()
}

/// The program failed, and exactly one JSON log line names the cause, without the password and the master key.
fn assert_stops(output: &Output, cause: &str) -> TestResult {
    let log = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_no_secret(&format!("{log}{errors}"));
    assert_eq!(output.status.code(), Some(1), "{log}{errors}");
    assert_eq!(log.lines().count(), 1, "{log}");
    let line: serde_json::Value = serde_json::from_str(&log)?;
    assert_eq!(line["level"], "ERROR");
    let named = line["cause"].as_str().unwrap_or_default();
    assert!(named.contains(cause), "{named}");
    Ok(())
}

fn assert_database_stops(test: &str, address: &str, cause: &str) -> TestResult {
    let url = format!("postgres://infra:{PASSWORD}@{address}/infra?sslmode=disable");
    let begin = Instant::now();
    let output = start(Some(&url), &web_folder(test)?)?;
    assert_stops(&output, cause)?;
    assert!(begin.elapsed() < Duration::from_secs(11));
    Ok(())
}

#[test]
fn refused_connection_stops_the_start() -> TestResult {
    assert_database_stops("refused", "127.0.0.1:1", "refused")
}

#[test]
fn unknown_host_stops_the_start() -> TestResult {
    assert_database_stops("unknown-host", "database.invalid", "lookup address")
}

#[test]
fn silent_database_stops_the_start() -> TestResult {
    let silent = TcpListener::bind("127.0.0.1:0")?;
    assert_database_stops(
        "silent",
        &silent.local_addr()?.to_string(),
        "no answer in 5 s",
    )
}

#[test]
fn wrong_password_stops_the_start() -> TestResult {
    let database = TcpListener::bind("127.0.0.1:0")?;
    let address = database.local_addr()?.to_string();
    let refusal = thread::spawn(move || refuse_password(&database));
    assert_database_stops("password", &address, "password authentication failed")?;
    let received = refusal.join().map_err(|_| "the test database failed")??;
    assert!(received.contains(PASSWORD), "the program sent no password");
    Ok(())
}

/// The part of the PostgreSQL protocol that asks for a password and refuses it.
fn refuse_password(database: &TcpListener) -> std::io::Result<String> {
    let (mut client, _) = database.accept()?;
    let mut message = [0; 1024];
    let _startup = client.read(&mut message)?;
    client.write_all(b"R\0\0\0\x08\0\0\0\x03")?;
    let length = client.read(&mut message)?;

    let fields = b"SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user \"infra\"\0\0";
    let size = u32::try_from(fields.len() + 4).map_err(std::io::Error::other)?;
    client.write_all(b"E")?;
    client.write_all(&size.to_be_bytes())?;
    client.write_all(fields)?;
    Ok(String::from_utf8_lossy(&message[..length]).into_owned())
}

#[test]
fn bad_database_url_stops_the_start_without_its_value() -> TestResult {
    let web = web_folder("database-url")?;
    assert_stops(&start(None, &web)?, "DATABASE_URL is missing")?;
    for url in [
        format!("mysql://infra:{PASSWORD}@localhost/infra"),
        format!("postgres://infra:{PASSWORD}@localhost:port/infra"),
        format!("postgres://localhost/infra?sslmode={PASSWORD}"),
    ] {
        assert_stops(&start(Some(&url), &web)?, "DATABASE_URL")?;
    }
    Ok(())
}

#[test]
fn unknown_url_parameter_stops_the_start_without_its_value() -> TestResult {
    let url = format!("postgres://infra@127.0.0.1:1/infra?sslmode=disable&pasword={PASSWORD}");
    let output = start(Some(&url), &web_folder("parameter")?)?;
    assert_stops(&output, "DATABASE_URL has an unknown parameter")
}

/// sqlx ignores a wrong value, so the connection could have no TLS without a message.
#[test]
fn unknown_tls_mode_stops_the_start_without_its_value() -> TestResult {
    let url = "postgres://infra@127.0.0.1:1/infra";
    let mut program = program(Some(url), &web_folder("tls-mode")?);
    let output = program.env("PGSSLMODE", PASSWORD).output()?;
    assert_stops(&output, "PGSSLMODE")
}

#[test]
fn missing_web_interface_stops_the_start() -> TestResult {
    let empty = Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-web");
    std::fs::create_dir_all(&empty)?;
    let output = start(Some("postgres://infra@localhost/infra"), &empty)?;
    assert_stops(&output, "INFRA_WEB_DIR")
}

#[test]
fn stop_signal_ends_a_start_that_waits_for_the_database() -> TestResult {
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("postgres://infra@{}/infra", silent.local_addr()?);
    let server = program(Some(&url), &web_folder("stop")?)
        // The level that an install has. Each other start here sets one.
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .spawn()?;
    let _connection = silent.accept()?;

    let begin = Instant::now();
    let sent = Command::new("kill").arg(server.id().to_string()).status()?;
    assert!(sent.success());
    let output = server.wait_with_output()?;
    let log = String::from_utf8_lossy(&output.stdout);
    assert_no_secret(&log);
    assert_eq!(output.status.code(), Some(0), "{log}");
    assert!(begin.elapsed() < Duration::from_secs(3), "{log}");
    let lines = log.lines().map(serde_json::from_str::<serde_json::Value>);
    let lines: Vec<_> = lines.collect::<Result<_, _>>()?;
    let said: Vec<_> = lines
        .iter()
        .map(|line| (&line["level"], &line["message"]))
        .collect();
    let expected = (&"INFO".into(), &"Infra got a stop signal".into());
    assert_eq!(said, [expected]);
    Ok(())
}

/// The four ways in which `INFRA_URL` can protect nobody, each with a part that the log must not show.
#[test]
fn infra_url_is_https_or_this_machine_without_more() -> TestResult {
    let web = web_folder("infra-url")?;
    let database = "postgres://infra@127.0.0.1:1/infra?sslmode=disable";
    let start = |url: &str| program(Some(database), &web).env("INFRA_URL", url).output();
    for good in [
        "https://infra.example",
        "https://infra.example:8443",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ] {
        // The start goes on to the database, which is not there.
        assert_stops(&start(good)?, "cannot connect to the database")?;
    }
    for bad in [
        format!("http://{PASSWORD}.example"),
        format!("http://127.0.0.1.{PASSWORD}.example"),
        format!("https://infra.example/{PASSWORD}"),
        format!("https://infra.example?x={PASSWORD}"),
        format!("https://admin:{PASSWORD}@infra.example"),
        format!("https://{PASSWORD}@infra.example"),
        format!("https://:{PASSWORD}@infra.example"),
        format!("ftp://{PASSWORD}.example"),
        "ftp://localhost".to_owned(),
        // Each of these looks like this machine, but the browser would send the cookie without https.
        format!("http://localhost.{PASSWORD}.example"),
        "http://0.0.0.0:8080".to_owned(),
        "http://10.1.2.3:8080".to_owned(),
        "http://[2001:db8::1]:8080".to_owned(),
        format!("{PASSWORD}.example"),
        String::new(),
    ] {
        assert_stops(&start(&bad)?, "INFRA_URL")?;
    }
    Ok(())
}

/// A database that counts the connections to it and answers none.
fn count_connections(database: TcpListener) -> std::io::Result<usize> {
    database.set_nonblocking(true)?;
    let mut connections = 0;
    while database.accept().is_ok() {
        connections += 1;
    }
    Ok(connections)
}

#[test]
fn a_wrong_command_shows_the_usage_and_starts_no_server() -> TestResult {
    let web = web_folder("wrong-command")?;
    // Somebody can type a password after the command, so the output must not repeat a word.
    let wrong = [
        &["password"][..],
        &["set-password", "administrator"],
        &["set-password", PASSWORD],
        &[PASSWORD],
    ];
    for arguments in wrong {
        let silent = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("postgres://infra:{PASSWORD}@{}/infra", silent.local_addr()?);
        let begin = Instant::now();
        let output = program(Some(&url), &web).args(arguments).output()?;
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_no_secret(&said);
        assert_eq!(output.status.code(), Some(1), "{arguments:?}: {said}");
        let has_usage = said.contains("infra-server set-password");
        assert!(has_usage, "{arguments:?}: {said}");
        // A Server that starts asks the database, and waits 5 s for it.
        assert_eq!(count_connections(silent)?, 0, "{arguments:?}");
        assert!(begin.elapsed() < Duration::from_secs(3), "{arguments:?}");
    }
    Ok(())
}

/// The command with only the database setting, which is all that it needs.
fn set_password(address: &str) -> std::io::Result<Output> {
    let url = format!("postgres://infra:{PASSWORD}@{address}/infra?sslmode=disable");
    Command::new(env!("CARGO_BIN_EXE_infra-server"))
        .arg("set-password")
        .env_clear()
        .env("DATABASE_URL", &url)
        // Shows a log that the command must not have.
        .env("RUST_LOG", "trace")
        .output()
}

/// The command failed with one sentence, and showed no password and no log.
fn assert_command_stops(output: &Output, cause: &str) {
    let shown = String::from_utf8_lossy(&output.stdout);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert_eq!(shown, "", "no password and no log on the standard output");
    assert_eq!(said.trim_end().lines().count(), 1, "one sentence: {said}");
    assert!(said.contains(cause), "{said}");
    assert!(!said.contains("INFRA_"), "{said}");
    assert!(!said.contains(PASSWORD), "{said}");
}

#[test]
fn the_command_stops_without_a_password_when_the_database_is_away() -> TestResult {
    assert_command_stops(&set_password("127.0.0.1:1")?, "database");
    Ok(())
}

/// A value that is no text is wrong and not missing.
#[test]
fn the_command_names_a_database_url_that_is_no_text() -> TestResult {
    let output = Command::new(env!("CARGO_BIN_EXE_infra-server"))
        .arg("set-password")
        .env_clear()
        .env("DATABASE_URL", OsStr::from_bytes(b"mysql://\xff"))
        .output()?;
    assert_command_stops(&output, "DATABASE_URL does not start with postgres://");
    Ok(())
}

/// A database that takes the connection and says nothing must not hold the command without end.
#[test]
fn the_command_stops_in_time_when_the_database_is_silent() -> TestResult {
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let begin = Instant::now();
    let output = set_password(&silent.local_addr()?.to_string())?;
    assert_command_stops(&output, "no answer in 5 s");
    assert!(begin.elapsed() < Duration::from_secs(11));
    Ok(())
}
