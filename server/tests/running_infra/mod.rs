//! Starts the real program with a database of its own, and talks to it as a browser does.

mod browser;
mod database;
pub mod guard;
mod starts;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

pub use browser::{Answer, Browser};
pub use database::Database;
pub use starts::{
    Stopped, assert_no_secret, forms_in_a_log, master_key, start_that_stops, wait_for_free_lock,
};
use tokio::time::sleep;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const START_LIMIT: Duration = Duration::from_secs(60);
const ANSWER_LIMIT: Duration = Duration::from_secs(20);
const PORTS_OF_A_TEST: u16 = 8;
pub const PASSWORD_LENGTH: usize = 26;

/// An address for browsers and one for Agents, which no other test of this run gets.
/// NOTE: not from the system. It also gives such a port to an outgoing connection before the program has it.
/// ponytail: two runs of these tests together can meet. Then add a part of `NEXTEST_RUN_ID`.
fn free_addresses() -> TestResult<[String; 2]> {
    let slot = std::env::var("NEXTEST_TEST_GLOBAL_SLOT");
    let slot: u16 = slot.map_err(|_| "start this test with nextest")?.parse()?;
    // Below the ports for outgoing connections of Linux and macOS.
    let first = 20_000 + slot * PORTS_OF_A_TEST;
    let mut free = Vec::new();
    for port in first..first + PORTS_OF_A_TEST {
        match TcpListener::bind(("127.0.0.1", port)) {
            Err(error) if error.kind() == ErrorKind::AddrInUse => {}
            listener => free.push(listener?.local_addr()?.to_string()),
        }
    }
    let [web, agent, ..] = &free[..] else {
        return Err(format!("no two free ports from {first} on").into());
    };
    Ok([web.clone(), agent.clone()])
}

/// Runs `infra-server <arguments>` with the database setting only, as an Administrator does on the host.
/// NOTE: without the master key, which the command does not need.
pub fn command(database_url: &str, arguments: &[&str]) -> std::io::Result<Output> {
    println!("infra-server {arguments:?}");
    Command::new(env!("CARGO_BIN_EXE_infra-server"))
        .args(arguments)
        .env_clear()
        .env("DATABASE_URL", database_url)
        // Shows a log that the command must not have: a log on the standard output is no password.
        .env("RUST_LOG", "trace")
        .output()
}

/// The real program, the database that only this test uses, and the log of the program.
pub struct Infra {
    program: Child,
    log: PathBuf,
    /// The length of the log before the last start, because each start adds to the same file.
    log_start: usize,
    /// The address at which the program listens, which is also `INFRA_URL`.
    pub url: String,
    /// The `INFRA_AGENT_LISTEN` of this Server: the address and the port at which an Agent joins.
    pub agent_port: String,
    pub database: Database,
    /// The `INFRA_MASTER_KEY` of this Server. Each test has another one.
    pub master_key: String,
}

impl Infra {
    /// `test` is a name of small letters and `_`, because the database gets it.
    pub async fn start(test: &str) -> TestResult<Self> {
        Self::start_with(Database::create(test).await?).await
    }

    /// Starts the program with a database that the test prepared, for example with a planted failure.
    pub async fn start_with(database: Database) -> TestResult<Self> {
        Self::start_with_settings(database, &[]).await
    }

    /// The same with more settings, each a name and a value.
    pub async fn start_with_settings(
        database: Database,
        settings: &[(&str, &str)],
    ) -> TestResult<Self> {
        let [address, agent_port] = free_addresses()?;
        let master_key = master_key()?;
        let (mut program, log) =
            starts::program(&database, [&address, &agent_port], &master_key).await?;
        let mut infra = Self {
            log_start: std::fs::read_to_string(&log)?.len(),
            program: program.envs(settings.iter().copied()).spawn()?,
            log,
            url: format!("http://{address}"),
            agent_port,
            database,
            master_key,
        };
        infra.wait_until_ready().await?;
        guard::install(&infra.database.pool).await?;
        Ok(infra)
    }

    /// The log of the program until now.
    pub fn log(&self) -> std::io::Result<String> {
        std::fs::read_to_string(&self.log)
    }

    async fn wait_until_ready(&mut self) -> TestResult {
        let begin = Instant::now();
        loop {
            let is_ready =
                matches!(self.browser().get("/readyz").await, Ok(answer) if answer.status == 200);
            if let Some(status) = self.program.try_wait()? {
                return Err(format!("the program stopped at the start: {status}").into());
            }
            // NOTE: the own log too, because after a port collision the program of another test answers.
            let log = self.log()?;
            let of_this_start = log.get(self.log_start..).unwrap_or_default();
            if is_ready && of_this_start.contains("Infra listens") {
                return Ok(());
            }
            if begin.elapsed() > START_LIMIT {
                return Err("the program is not ready in time".into());
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    /// A browser without cookies.
    pub fn browser(&self) -> Browser {
        Browser {
            url: self.url.clone(),
            cookies: BTreeMap::new(),
            cookie_values: Vec::new(),
        }
    }

    /// Runs `infra-server set-password` beside the Server. Gives the password that the command showed.
    pub fn set_password(&self) -> TestResult<String> {
        let output = command(&self.database.url, &["set-password"])?;
        let said = String::from_utf8(output.stderr)?;
        if output.status.code() != Some(0) {
            let status = output.status;
            return Err(format!("set-password failed with {status}: {said}").into());
        }
        // NOTE: no message shows the standard output, because CodeQL refuses a secret in the output of a test too.
        let shown = String::from_utf8(output.stdout)?;
        let secret = shown.strip_suffix('\n').unwrap_or(&shown);
        assert_eq!(
            secret.len(),
            PASSWORD_LENGTH,
            "only the password is on the standard output"
        );
        assert!(
            secret.bytes().all(|sign| sign.is_ascii_alphanumeric()),
            "the password has only letters and digits"
        );
        let different: BTreeSet<u8> = secret.bytes().collect();
        assert!(different.len() >= 8, "the password is not random");
        assert!(said.contains("administrator"), "no name: {said}");
        assert!(
            !said.contains(secret),
            "the standard error has the password"
        );
        let has_log = said.lines().any(|line| line.starts_with('{'));
        assert!(!has_log, "the command starts no JSON log: {said}");
        Ok(secret.to_owned())
    }

    fn send_stop_signal(&self) -> TestResult {
        let sent = Command::new("kill")
            .arg(self.program.id().to_string())
            .status()?;
        assert!(sent.success(), "the program got no stop signal");
        Ok(())
    }

    /// Sends the stop signal and waits until the program has it. Then the program still ends what runs.
    pub async fn begin_stop(&self) -> TestResult {
        self.send_stop_signal()?;
        let begin = Instant::now();
        loop {
            let log = self.log()?;
            let of_this_start = log.get(self.log_start..).unwrap_or_default();
            if of_this_start.contains("Infra got a stop signal") {
                return Ok(());
            }
            if begin.elapsed() > START_LIMIT {
                return Err("the program does not see the stop signal".into());
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Stops the program and gives its log. The database stays, so the test calls `guard::check` itself.
    pub fn stop_program(&mut self) -> TestResult<String> {
        self.send_stop_signal()?;
        self.wait_for_end()
    }

    /// Waits for the end of a program that has the stop signal, and gives its log.
    pub fn wait_for_end(&mut self) -> TestResult<String> {
        println!("wait for the end of the Server");
        self.program.wait()?;
        println!("the Server ended");
        let log = std::fs::read_to_string(&self.log)?;
        assert!(log.contains("Infra listens"), "the log is not complete");
        Ok(log)
    }

    /// Stops the program and gives its log. Removes the database, which a test that fails keeps for the search.
    /// Fails when the program or the command changed a row without a History entry in the same transaction.
    pub async fn stop(mut self) -> TestResult<String> {
        let log = self.stop_program()?;
        guard::check(&self.database.pool).await?;
        self.database.remove().await?;
        Ok(log)
    }

    /// Stops the program and fails when its log has one of the secrets, a proof to join, or the master key.
    pub async fn stop_without_a_secret_in_the_log(self, secrets: &[String]) -> TestResult {
        let master_key = self.master_key.clone();
        let log = self.stop().await?;
        assert!(!secrets.is_empty(), "the test names no secret");
        assert_no_secret(&log, secrets, &master_key)
    }
}

impl Drop for Infra {
    fn drop(&mut self) {
        if let Err(error) = self.program.kill().and_then(|()| self.program.wait()) {
            println!("the program is still there: {error}");
        }
        // nextest shows this output only when the test fails.
        match std::fs::read_to_string(&self.log) {
            Ok(log) => println!("{log}"),
            Err(error) => println!("no log: {error}"),
        }
    }
}
