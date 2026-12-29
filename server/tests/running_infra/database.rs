//! A database of its own for each test, on a PostgreSQL server that somebody gives or in a container.

use std::process::Command;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sqlx::postgres::{PgConnectOptions, PgPool};
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use tokio::time::sleep;
use url::Url;

use super::{START_LIMIT, TestResult, guard};

const CONTAINER_PASSWORD: &str = "infra-test";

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
    // NOTE: only the first word, because the others have the password.
    println!("docker {:?} for the database", arguments.first());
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

/// A database that only this test uses. It is empty until a Server starts with it.
pub struct Database {
    /// The `DATABASE_URL` of this database.
    pub url: String,
    /// The connections of the test, which have a name that the guard ignores.
    pub pool: PgPool,
    pub(super) name: String,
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
