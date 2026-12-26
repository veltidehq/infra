//! More than one start with one database: the master key, a start that must stop, and a second start.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::time::sleep;

use super::{Database, Infra, START_LIMIT, TestResult, free_port};

/// A new master key: 32 random bytes in base64.
/// Made at run time, because CodeQL refuses a secret in the code of a test too.
pub fn master_key() -> TestResult<String> {
    let mut key = [0; 32];
    rand::fill(&mut key)?;
    Ok(STANDARD.encode(key))
}

/// The bytes of a master key, for the forms in which a log can have it.
pub(super) fn bytes_of(master_key: &str) -> TestResult<Vec<u8>> {
    Ok(STANDARD.decode(master_key)?)
}

/// The program with the settings of a test, and the log to which each start with this database adds.
pub(super) fn program(
    database: &Database,
    address: &str,
    master_key: &str,
) -> TestResult<(Command, PathBuf)> {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(&database.name);
    std::fs::create_dir_all(&folder)?;
    std::fs::write(folder.join("index.html"), "<h1>Infra</h1>")?;
    let log = folder.join("log.jsonl");
    let output = OpenOptions::new().create(true).append(true).open(&log)?;
    let mut program = Command::new(env!("CARGO_BIN_EXE_infra-server"));
    program
        .env_clear()
        .env("DATABASE_URL", &database.url)
        .env("INFRA_LISTEN", address)
        .env("INFRA_URL", format!("http://{address}"))
        .env("INFRA_WEB_DIR", &folder)
        .env("INFRA_MASTER_KEY", master_key)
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
/// Fails when the program listens, because a Server that must not start is then open to everybody.
pub async fn start_that_stops(database: &Database, master_key: &str) -> TestResult<Stopped> {
    let address = format!("127.0.0.1:{}", free_port()?);
    let (mut program, log) = program(database, &address, master_key)?;
    let before = std::fs::read_to_string(&log)?.len();
    let mut program = Running(program.spawn()?);
    let begin = Instant::now();
    loop {
        let status = program.0.try_wait()?;
        let said = std::fs::read_to_string(&log)?;
        let said = said.get(before..).unwrap_or_default();
        if let Some(status) = status {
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
    /// Starts the stopped program again, with the same database, address and master key.
    pub async fn start_again(&mut self) -> TestResult {
        let address = self.url.trim_start_matches("http://");
        let (mut program, _) = program(&self.database, address, &self.master_key)?;
        self.log_start = self.log()?.len();
        self.program = program.spawn()?;
        self.wait_until_ready().await
    }
}
