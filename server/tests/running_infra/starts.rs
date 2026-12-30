//! More than one start with one database: the master key, a start that must stop, and a second start.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use tokio::time::sleep;

use super::{Database, Infra, START_LIMIT, TestResult, free_addresses};

/// 256 bits in base64url without padding.
const SECRET_LENGTH: usize = 43;

/// A new master key: 32 random bytes in base64.
/// Made at run time, because CodeQL refuses a secret in the code of a test too.
pub fn master_key() -> TestResult<String> {
    let mut key = [0; 32];
    rand::fill(&mut key)?;
    Ok(STANDARD.encode(key))
}

/// The forms in which a log can show a hash: hexadecimal digits, a list of numbers and base64.
pub fn forms_in_a_log(hash: &[u8]) -> [String; 4] {
    [
        hash.iter().map(|byte| format!("{byte:02x}")).collect(),
        format!("{hash:?}"),
        STANDARD_NO_PAD.encode(hash),
        URL_SAFE_NO_PAD.encode(hash),
    ]
}

/// Fails when the log has one of the secrets, a proof to join, or the master key in one of its forms.
pub fn assert_no_secret(log: &str, secrets: &[String], master_key: &str) -> TestResult {
    // Each proof begins with this word, also one that no answer gave to the test.
    let mut own = vec!["infra-agent.".to_owned()];
    own.push(master_key.trim_end_matches('=').to_owned());
    own.extend(forms_in_a_log(&STANDARD.decode(master_key)?));
    // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
    for (position, secret) in secrets.iter().chain(&own).enumerate() {
        assert!(secret.len() >= 8, "secret {position} is too short");
        assert!(
            !log.contains(secret.as_str()),
            "the log has secret {position}"
        );
    }
    // Also the secret alone of a proof that no answer gave to the test, because its Create failed.
    let is_sign = |sign: char| sign.is_ascii_alphanumeric() || "-_".contains(sign);
    let has_a_bare_secret = log
        .split(|sign| !is_sign(sign))
        .any(|word| word.len() == SECRET_LENGTH);
    assert!(!has_a_bare_secret, "the log has a word as long as a secret");
    Ok(())
}

const SERVER_LOCKS: &str = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'
    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";

/// Waits until no Server has the lock. PostgreSQL can need some time to see that a program is gone.
pub async fn wait_for_free_lock(database: &Database) -> TestResult {
    let begin = Instant::now();
    while database.number(SERVER_LOCKS).await? > 0 {
        if begin.elapsed() > START_LIMIT {
            return Err("the lock of the Server before is still there".into());
        }
        sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

/// The program with the settings of a test, and the log to which each start with this database adds.
/// No test starts two Servers together, so a lock that is there is of a start that ended.
pub(super) async fn program(
    database: &Database,
    [web, agent]: [&str; 2],
    master_key: &str,
) -> TestResult<(Command, PathBuf)> {
    wait_for_free_lock(database).await?;
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(&database.name);
    std::fs::create_dir_all(&folder)?;
    std::fs::write(folder.join("index.html"), "<h1>Infra</h1>")?;
    let log = folder.join("log.jsonl");
    let output = OpenOptions::new().create(true).append(true).open(&log)?;
    let mut program = Command::new(env!("CARGO_BIN_EXE_infra-server"));
    program
        .env_clear()
        .env("DATABASE_URL", &database.url)
        .env("INFRA_LISTEN", web)
        .env("INFRA_URL", format!("http://{web}"))
        // Never the default, because tests run together.
        .env("INFRA_AGENT_LISTEN", agent)
        .env("INFRA_WEB_DIR", &folder)
        .env("INFRA_MASTER_KEY", master_key)
        // No test loads data from the internet. This source refuses the connection, so Grype never starts.
        .env("INFRA_DATA_SOURCE", "http://127.0.0.1:1/latest.json")
        .env("INFRA_DATA_DIR", folder.join("data"))
        .env("INFRA_GRYPE", env!("CARGO_BIN_EXE_infra-server"))
        // Shows each line that the program itself can write, so that none of them has a secret. River writes some at any time,
        // and tests count the new lines.
        .env("RUST_LOG", "info,infra_server=trace,riverqueue=off")
        // Also the standard error, where a panic writes.
        .stderr(output.try_clone()?)
        .stdout(output);
    Ok((program, log))
}

/// A program that does not stay when the test fails before its end.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill().and_then(|()| self.0.wait()) {
            println!("the program is still there: {error}");
        }
    }
}

/// What a start left that stopped by itself: its exit code and the lines that it added to the log.
pub struct Stopped {
    pub code: Option<i32>,
    pub log: String,
}

/// Starts the program with this database and this master key, and waits until it stops by itself.
/// Fails when the program listens, or when the new lines of the log have this master key.
pub async fn start_that_stops(database: &Database, master_key: &str) -> TestResult<Stopped> {
    let [web, agent] = free_addresses()?;
    let (mut program, log) = program(database, [&web, &agent], master_key).await?;
    let before = std::fs::read_to_string(&log)?.len();
    let mut program = Running(program.spawn()?);
    let begin = Instant::now();
    loop {
        let status = program.0.try_wait()?;
        let said = std::fs::read_to_string(&log)?;
        let said = said.get(before..).unwrap_or_default();
        if let Some(status) = status {
            assert_no_secret(said, &[], master_key)?;
            let (code, log) = (status.code(), said.to_owned());
            return Ok(Stopped { code, log });
        }
        if said.contains("Infra listens") {
            return Err("the start did not stop: Infra listens".into());
        }
        if begin.elapsed() > START_LIMIT {
            return Err("the start did not stop in time".into());
        }
        sleep(Duration::from_millis(50)).await;
    }
}

impl Infra {
    /// Starts the stopped program again, with the same database, addresses and master key.
    pub async fn start_again(&mut self) -> TestResult {
        self.start_again_with(&[]).await
    }

    /// The same with more settings, each a name and a value.
    pub async fn start_again_with(&mut self, settings: &[(&str, &str)]) -> TestResult {
        let address = self.url.trim_start_matches("http://");
        let addresses = [address, &self.agent_port];
        let (mut program, _) = program(&self.database, addresses, &self.master_key).await?;
        self.log_start = self.log()?.len();
        self.program = program.envs(settings.iter().copied()).spawn()?;
        self.wait_until_ready().await
    }
}
