//! Starts the real program with a database of its own, and talks to it as a browser does.

pub mod guard;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::File;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPool};
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use url::Url;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const START_LIMIT: Duration = Duration::from_secs(60);
const ANSWER_LIMIT: Duration = Duration::from_secs(20);
const CONTAINER_PASSWORD: &str = "infra-test";
/// The largest name and value of one cookie that each browser keeps.
const COOKIE_LIMIT: usize = 4096;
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
    /// The address at which the program listens, which is also `INFRA_URL`.
    pub url: String,
    pub database: Database,
}

impl Infra {
    /// `test` is a name of small letters and `_`, because the database gets it.
    pub async fn start(test: &str) -> TestResult<Self> {
        let database = Database::create(test).await?;
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(&database.name);
        std::fs::create_dir_all(&folder)?;
        std::fs::write(folder.join("index.html"), "<h1>Infra</h1>")?;
        let log = folder.join("log.jsonl");
        let output = File::create(&log)?;
        let address = format!("127.0.0.1:{}", free_port()?);
        let url = format!("http://{address}");

        let mut program = Command::new(env!("CARGO_BIN_EXE_infra-server"));
        program
            .env_clear()
            .env("DATABASE_URL", &database.url)
            .env("INFRA_LISTEN", &address)
            .env("INFRA_URL", &url)
            .env("INFRA_WEB_DIR", &folder)
            // Also the standard error, where a panic writes.
            .stderr(output.try_clone()?)
            .stdout(output);
        let mut infra = Self {
            program: program.spawn()?,
            log,
            url,
            database,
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
            if is_ready && std::fs::read_to_string(&self.log)?.contains("Infra listens") {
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

    /// Stops the program and gives its log. The database stays.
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
        let missing = guard::changes_without_entry(&self.database.pool).await?;
        assert!(missing.is_empty(), "no History entry for: {missing:?}");
        self.database.remove().await?;
        Ok(log)
    }

    /// Stops the program and fails when its log has one of the secrets.
    pub async fn stop_without_a_secret_in_the_log(self, secrets: &[String]) -> TestResult {
        let log = self.stop().await?;
        assert!(!secrets.is_empty(), "the test names no secret");
        // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
        for (position, secret) in secrets.iter().enumerate() {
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

/// Keeps cookies and sends them back, as a browser does. It follows no redirect.
pub struct Browser {
    url: String,
    pub cookies: BTreeMap<String, String>,
    /// Each cookie value that the program sent, also the ones that it cleared later.
    pub cookie_values: Vec<String>,
}

impl Browser {
    pub async fn get(&mut self, path: &str) -> TestResult<Answer> {
        self.send("GET", path, &[]).await
    }

    /// A request with the `Origin` headers of `origins`. A browser adds one to a request that is not a GET.
    pub async fn send(&mut self, method: &str, path: &str, origins: &[&str]) -> TestResult<Answer> {
        self.send_body(method, path, origins, None).await
    }

    /// A request from a page of Infra with a JSON body.
    pub async fn send_json(&mut self, method: &str, path: &str, body: &str) -> TestResult<Answer> {
        let (origin, content) = (self.url.clone(), ("application/json", body));
        self.send_body(method, path, &[&origin], Some(content))
            .await
    }

    /// What the sign-in form sends.
    pub async fn sign_in(&mut self, password: &str) -> TestResult<Answer> {
        let body = json!({ "password": password }).to_string();
        self.send_json("POST", "/api/v1/sessions", &body).await
    }

    /// `content` is the `Content-Type`, which a request can leave out, and the body.
    pub async fn send_body(
        &mut self,
        method: &str,
        path: &str,
        origins: &[&str],
        content: Option<(&str, &str)>,
    ) -> TestResult<Answer> {
        let address = self.url.trim_start_matches("http://");
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\n");
        if let Some((content_type, body)) = content {
            if !content_type.is_empty() {
                request += &format!("Content-Type: {content_type}\r\n");
            }
            request += &format!("Content-Length: {}\r\n", body.len());
        }
        for origin in origins {
            request += &format!("Origin: {origin}\r\n");
        }
        if !self.cookies.is_empty() {
            let cookies: Vec<_> = self.cookies.iter().collect();
            let cookies = cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"));
            request += &format!("Cookie: {}\r\n", cookies.collect::<Vec<_>>().join("; "));
        }
        request += "Connection: close\r\n\r\n";
        request += content.map_or("", |(_, body)| body);

        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut response = String::new();
        timeout(ANSWER_LIMIT, stream.read_to_string(&mut response)).await??;
        let answer = Answer::read(&response)?;
        for cookie in answer.headers("set-cookie") {
            let (pair, attributes) = cookie.split_once(';').unwrap_or((cookie, ""));
            let (name, value) = pair.split_once('=').ok_or("a cookie without a value")?;
            if pair.len() > COOKIE_LIMIT {
                return Err(format!("a browser drops {name}: {} bytes", pair.len()).into());
            }
            let has = |wanted| attributes.split(';').any(|one| one.trim() == wanted);
            if name.starts_with("__Host-") && !(has("Secure") && has("Path=/")) {
                return Err(format!("a browser refuses {name}: {attributes}").into());
            }
            if value.is_empty() || attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
                self.cookie_values.push(value.to_owned());
            }
        }
        Ok(answer)
    }
}

pub struct Answer {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: String,
}

/// Without the headers, because a failed test must not print the value of a cookie.
impl std::fmt::Debug for Answer {
    fn fmt(&self, text: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(text, "{} {}", self.status, self.body)
    }
}

impl Answer {
    fn read(response: &str) -> TestResult<Self> {
        let (head, body) = response.split_once("\r\n\r\n").ok_or("no HTTP response")?;
        let mut lines = head.split("\r\n");
        let status = lines.next().and_then(|line| line.split(' ').nth(1));
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
            .collect();
        Ok(Self {
            status: status.ok_or("no HTTP status")?.parse()?,
            headers,
            body: body.to_owned(),
        })
    }

    /// Each value of the header `name`, which is in small letters.
    pub fn headers(&self, name: &str) -> Vec<&str> {
        let named = self.headers.iter().filter(|(header, _)| header == name);
        named.map(|(_, value)| value.as_str()).collect()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers(name).first().copied()
    }

    /// The whole `Set-Cookie` value of the cookie `name`.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        let mut cookies = self.headers("set-cookie").into_iter();
        cookies.find(|cookie| cookie.starts_with(&format!("{name}=")))
    }

    pub fn json(&self) -> TestResult<Value> {
        Ok(serde_json::from_str(&self.body)?)
    }
}
