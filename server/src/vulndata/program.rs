//! Runs Grype with limits for time, memory and output, and with an empty environment. Nothing else here may use it.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use rustix::process::{Resource, Rlimit, setrlimit};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::timeout;

/// The command of `infra-server` that limits its own memory and then becomes the program.
/// NOTE: std has no safe way to do it between the start of a process and its program.
pub const RUN_LIMITED: &str = "run-limited";
/// The largest file that a program may write: four times the database of today.
const FILE_LIMIT: u64 = 16 << 30;
/// How much of the end of the standard error stays.
const LAST_WORDS: usize = 4096;

#[derive(Clone, Copy)]
pub struct Limits {
    pub time: Duration,
    /// Of the address space, in bytes.
    pub memory: u64,
    /// In bytes.
    pub output: u64,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    NotStarted(String),
    TooSlow,
    TooMuchOutput,
    /// It ended with a failure: its exit code, if no signal ended it, and the end of its standard error.
    Failed(Option<i32>, String),
}

/// Gives what the program says on its standard output. `server` is this program, and both paths are full.
/// NOTE: SQLite in Grype writes temporary files to `folder` when the system has no other place for them.
pub async fn run(
    server: &Path,
    folder: &Path,
    program: &Path,
    arguments: &[&OsStr],
    limits: Limits,
) -> Result<Vec<u8>, Error> {
    let mut command = Command::new(server);
    command
        .arg(RUN_LIMITED)
        .arg(limits.memory.to_string())
        .arg(program)
        .args(arguments)
        .current_dir(folder);
    run_command(command, limits).await
}

async fn run_command(mut command: Command, limits: Limits) -> Result<Vec<u8>, Error> {
    let not_started = |error: io::Error| Error::NotStarted(error.to_string());
    let mut program = command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Each return before its end kills it, also a stop of the Server.
        .kill_on_drop(true)
        .spawn()
        .map_err(not_started)?;
    let (Some(output), Some(errors)) = (program.stdout.take(), program.stderr.take()) else {
        return Err(Error::NotStarted("no output".to_owned()));
    };
    let ends = async {
        let (said, words) =
            tokio::try_join!(read_all(output, limits.output), read_last_words(errors))?;
        Ok((
            said,
            words,
            program.wait().await.map_err(|error| failed(&error))?,
        ))
    };
    let (said, words, status) = timeout(limits.time, ends)
        .await
        .map_err(|_| Error::TooSlow)??;
    if ExitStatus::success(&status) {
        Ok(said)
    } else {
        Err(Error::Failed(status.code(), words))
    }
}

fn failed(error: &io::Error) -> Error {
    Error::Failed(None, error.to_string())
}

async fn read_all(output: impl AsyncRead + Unpin, limit: u64) -> Result<Vec<u8>, Error> {
    let mut said = Vec::new();
    // One byte more shows that the output is too long.
    let mut output = output.take(limit + 1);
    let read = output.read_to_end(&mut said).await;
    read.map_err(|error| failed(&error))?;
    if said.len() as u64 > limit {
        return Err(Error::TooMuchOutput);
    }
    Ok(said)
}

/// Reads all of it, because a full pipe would stop the program.
async fn read_last_words(mut errors: impl AsyncRead + Unpin) -> Result<String, Error> {
    let mut last = Vec::new();
    let mut part = [0; LAST_WORDS];
    loop {
        let size = errors.read(&mut part).await;
        let size = size.map_err(|error| failed(&error))?;
        if size == 0 {
            return Ok(String::from_utf8_lossy(&last).trim().to_owned());
        }
        last.extend_from_slice(&part[..size]);
        last.drain(..last.len().saturating_sub(LAST_WORDS));
    }
}

/// The other side of `run`: takes the limits for its memory and its files, and becomes the program. Only a failure comes back, as its words.
pub fn become_program(memory: &OsStr, program: &OsStr, arguments: &[OsString]) -> String {
    let Some(memory) = memory.to_str().and_then(|memory| memory.parse().ok()) else {
        return "the limit for the memory is no number".to_owned();
    };
    for (resource, most) in [(Resource::As, memory), (Resource::Fsize, FILE_LIMIT)] {
        let limit = Rlimit {
            current: Some(most),
            maximum: Some(most),
        };
        if let Err(error) = setrlimit(resource, limit) {
            return format!("the limit for {resource:?} does not work: {error}");
        }
    }
    let error = std::process::Command::new(program).args(arguments).exec();
    format!("{} does not start: {error}", program.display())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    const LIMITS: Limits = Limits {
        time: Duration::from_secs(30),
        memory: 0,
        output: 1024,
    };

    async fn shell(script: &str, limits: Limits) -> Result<String, Error> {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).current_dir("/");
        let said = run_command(command, limits).await?;
        Ok(String::from_utf8(said).unwrap())
    }

    /// Waits until the system has no process with this ID, or only one that ended.
    async fn assert_killed(id: &str) {
        let begin = Instant::now();
        let is_there = || {
            let said = std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", id])
                .output();
            let state = String::from_utf8(said.unwrap().stdout).unwrap();
            !state.trim().is_empty() && !state.trim().starts_with('Z')
        };
        while is_there() {
            assert!(begin.elapsed() < Duration::from_secs(5), "{id} still runs");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn a_program_has_no_environment_and_no_input() {
        let said = run_command(Command::new("/usr/bin/env"), LIMITS).await;
        assert_eq!(said, Ok(Vec::new()));
        assert_eq!(shell("cat; echo end", LIMITS).await, Ok("end\n".to_owned()));
    }

    #[tokio::test]
    async fn a_failure_has_the_code_and_the_last_words() {
        let failure = |code, words: &str| Err(Error::Failed(code, words.to_owned()));
        let said = shell("echo no; echo 'disk full' >&2; exit 3", LIMITS).await;
        assert_eq!(said, failure(Some(3), "disk full"));
        assert_eq!(shell("kill -9 $$", LIMITS).await, failure(None, ""));
        // More than a pipe holds.
        let script = "yes 1234567 | head -n 100000 >&2; echo the end >&2; exit 1";
        let Err(Error::Failed(Some(1), words)) = shell(script, LIMITS).await else {
            panic!("no failure");
        };
        assert!(words.ends_with("the end"), "{words}");
        assert!(words.len() <= LAST_WORDS);
        let absent = Command::new("/usr/bin/no-such-program");
        let absent = run_command(absent, LIMITS).await;
        assert!(matches!(absent, Err(Error::NotStarted(_))));
    }

    #[tokio::test]
    async fn the_output_has_a_limit() {
        let limits = Limits {
            output: 4,
            ..LIMITS
        };
        assert_eq!(shell("printf abcd", limits).await, Ok("abcd".to_owned()));
        let long = shell("printf abcde", limits).await;
        assert_eq!(long, Err(Error::TooMuchOutput));
    }

    #[tokio::test]
    async fn a_program_that_never_ends_is_killed_and_also_when_nobody_waits_any_more() {
        let folder = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        std::fs::create_dir(&folder).unwrap();
        let script = |name: &str, then: &str| {
            let file = folder.join(name);
            (format!("echo $$ > {}; {then}", file.display()), file)
        };
        let limits = Limits {
            time: Duration::from_millis(500),
            ..LIMITS
        };
        for (name, then, expected) in [
            ("hangs", "exec sleep 60", Error::TooSlow),
            ("talks", "exec cat /dev/zero", Error::TooMuchOutput),
        ] {
            let (script, file) = script(name, then);
            assert_eq!(shell(&script, limits).await, Err(expected), "{name}");
            assert_killed(std::fs::read_to_string(&file).unwrap().trim()).await;
        }
        // As in a stop of the Server, which drops the check.
        let (script, file) = script("dropped", "exec sleep 60");
        let dropped = timeout(Duration::from_millis(500), shell(&script, LIMITS)).await;
        assert!(dropped.is_err());
        assert_killed(std::fs::read_to_string(&file).unwrap().trim()).await;
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
