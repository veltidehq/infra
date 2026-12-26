//! Starts the real program with a database of its own, and talks to it as a browser does.

mod browser;
pub mod guard;
mod starts;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use browser::{Answer, Browser};
use sqlx::postgres::{PgConnectOptions, PgPool};
use sqlx::{AssertSqlSafe, Connection, PgConnection};
pub use starts::{Stopped, master_key, start_that_stops};
use tokio::time::sleep;
use url::Url;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const START_LIMIT: Duration = Duration::from_secs(60);
const ANSWER_LIMIT: Duration = Duration::from_secs(20);
const CONTAINER_PASSWORD: &str = "infra-test";
pub const PASSWORD_LENGTH: usize = 26;

/// The PostgreSQL server of `INFRA_TEST_DATABASE_URL`, or a container that goes away with the test.
enum DatabaseServer {
    Given,
    Container(String),
}

impl Drop for DatabaseServer {
    fn drop(&mut self) {
        if let Self::Container(id) = self
            && let Err(error) = docker(&["rm", "--force", "--volumes", id])
        {
            println!("the database container is still there: {error}");
        }
    }
}

fn docker(arguments: &[&str]) -> TestResult<String> {
    let output = Command::new("docker").args(arguments).output()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        return Err(format!("docker {arguments:?} failed:\n{text}{errors}").into());
    }
    Ok(text)
}

/// Starts the PostgreSQL image of the installation. Gives the address of its first database.
fn start_container() -> TestResult<(DatabaseServer, String)> {
    let compose = concat!(env!("CARGO_MANIFEST_DIR"), "/../deploy/compose.yaml");
    let compose = std::fs::read_to_string(compose)?;
    let image = compose
        .lines()
        .filter_map(|line| line.trim().strip_prefix("image: "))
        .find(|image| image.starts_with("postgres:"))
        .ok_or("deploy/compose.yaml names no PostgreSQL image")?;
    let password = format!("POSTGRES_PASSWORD={CONTAINER_PASSWORD}");
    let publish = ["--publish", "127.0.0.1::5432", "--env", &password];
    let id = docker(&[&["run", "--detach"], &publish[..], &[image]].concat())?;
    let server = DatabaseServer::Container(id.clone());
    let address = docker(&["port", &id, "5432/tcp"])?;
    let address = address.lines().next().ok_or("the container has no port")?;
    let url = format!("postgres://postgres:{CONTAINER_PASSWORD}@{address}/postgres");
    Ok((server, url))
}

/// Waits for the server, because the image starts PostgreSQL some seconds after the container.
async fn connect(url: &str) -> TestResult<PgConnection> {
    let begin = Instant::now();
    loop {
        match PgConnection::connect(url).await {
            Ok(connection) => return Ok(connection),
            Err(error) if begin.elapsed() > START_LIMIT => return Err(error.into()),
            Err(_) => sleep(Duration::from_millis(200)).await,
        }
    }
}

fn free_port() -> TestResult<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// A database that only this test uses. It is empty until a Server starts with it.
pub struct Database {
    /// The `DATABASE_URL` of this database.
    pub url: String,
    /// The connections of the test, which have a name that the guard ignores.
    pub pool: PgPool,
    name: String,
    /// The first database of the server, in which this test made its own one.
    made_in: String,
    _server: DatabaseServer,
}

impl Database {
    /// `test` is a name of small letters and `_`, because the database gets it.
    pub async fn create(test: &str) -> TestResult<Self> {
        let (server, made_in) = match std::env::var("INFRA_TEST_DATABASE_URL") {
            Ok(url) if !url.is_empty() => (DatabaseServer::Given, url),
            _ => start_container()?,
        };
        let moment = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let name = format!("infra_test_{test}_{moment:x}");
        let mut connection = connect(&made_in).await?;
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut connection)
            .await?;
        connection.close().await?;
        let mut url = Url::parse(&made_in)?;
        url.set_path(&name);
        let as_test = PgConnectOptions::from_str(url.as_str())?;
        let as_test = as_test.application_name(guard::TEST_CONNECTION);
        Ok(Self {
            pool: PgPool::connect_lazy_with(as_test),
            url: url.into(),
            name,
            made_in,
            _server: server,
        })
    }

    /// The number that one SQL question gives, for example a count of rows.
    pub async fn number(&self, question: &'static str) -> TestResult<i64> {
        Ok(sqlx::query_scalar(question).fetch_one(&self.pool).await?)
    }

    /// The number of one SQL question that can have no answer, for example a time that is not set.
    pub async fn number_if_set(&self, question: &'static str) -> TestResult<Option<i64>> {
        Ok(sqlx::query_scalar(question).fetch_one(&self.pool).await?)
    }

    pub async fn text(&self, question: &'static str) -> TestResult<String> {
        Ok(sqlx::query_scalar(question).fetch_one(&self.pool).await?)
    }

    /// Makes one change. Fails when the change found no row, so that a test cannot go on without it.
    pub async fn change(&self, statement: &'static str) -> TestResult {
        let changed = sqlx::query(statement).execute(&self.pool).await?;
        if changed.rows_affected() == 0 {
            return Err(format!("no row changed: {statement}").into());
        }
        Ok(())
    }

    /// Removes the database, which a test that fails keeps for the search.
    pub async fn remove(&self) -> TestResult {
        self.pool.close().await;
        let mut connection = connect(&self.made_in).await?;
        sqlx::query(AssertSqlSafe(format!("DROP DATABASE {}", self.name)))
            .execute(&mut connection)
            .await?;
        Ok(connection.close().await?)
    }
}

/// Runs `infra-server <arguments>` with the database setting only, as an Administrator does on the host.
/// NOTE: without the master key, which the command does not need.
pub fn command(database_url: &str, arguments: &[&str]) -> std::io::Result<Output> {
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
        let address = format!("127.0.0.1:{}", free_port()?);
        let master_key = master_key()?;
        let (mut program, log) = starts::program(&database, &address, &master_key)?;
        let mut infra = Self {
            log_start: std::fs::read_to_string(&log)?.len(),
            program: program.spawn()?,
            log,
            url: format!("http://{address}"),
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

    /// Stops the program and gives its log. The database stays, so the test calls `guard::check` itself.
    pub fn stop_program(&mut self) -> TestResult<String> {
        let sent = Command::new("kill")
            .arg(self.program.id().to_string())
            .status()?;
        assert!(sent.success(), "the program got no stop signal");
        self.program.wait()?;
        let log = std::fs::read_to_string(&self.log)?;
        assert!(log.contains("Infra listens"), "the log is not complete");
        Ok(log)
    }

    /// Stops the program and gives its log. Removes the database, which a test that fails keeps for the search.
    /// Fails when the program or the command changed a row without a History entry in the same transaction.
    async fn stop(mut self) -> TestResult<String> {
        let log = self.stop_program()?;
        guard::check(&self.database.pool).await?;
        self.database.remove().await?;
        Ok(log)
    }

    /// Stops the program and fails when its log has one of the secrets, or the master key in one of its forms.
    pub async fn stop_without_a_secret_in_the_log(self, secrets: &[String]) -> TestResult {
        let mut own = vec![self.master_key.trim_end_matches('=').to_owned()];
        own.extend(crate::forms_in_a_log(&starts::bytes_of(&self.master_key)?));
        let log = self.stop().await?;
        assert!(!secrets.is_empty(), "the test names no secret");
        // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
        for (position, secret) in secrets.iter().chain(&own).enumerate() {
            assert!(secret.len() >= 8, "secret {position} is too short");
            assert!(
                !log.contains(secret.as_str()),
                "the log has secret {position}"
            );
        }
        Ok(())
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
