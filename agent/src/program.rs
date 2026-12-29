//! Runs a program of the Machine that only reads, for a report. Nothing else here may use it.

use std::io::ErrorKind;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

const LIMITS: Limits = Limits {
    time: Duration::from_secs(60),
    output: 32 * 1024 * 1024,
    other_success: None,
};

#[derive(Clone, Copy)]
struct Limits {
    time: Duration,
    /// In bytes.
    output: u64,
    /// An exit code that is no failure, beside 0.
    other_success: Option<i32>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    /// This Machine does not have the program.
    Absent,
    /// It did not start, ended with an exit code, needed too much time or said too much.
    Failed,
}

/// Gives what the program says on its standard output. `path` is the full path, because the environment is empty.
pub async fn read_from(path: &str, arguments: &[&str]) -> Result<String, Error> {
    read_with(path, arguments, LIMITS).await
}

/// The same for a program that also ends with `code` when nothing failed.
pub async fn read_with_code(path: &str, arguments: &[&str], code: i32) -> Result<String, Error> {
    let limits = Limits {
        other_success: Some(code),
        ..LIMITS
    };
    read_with(path, arguments, limits).await
}

async fn read_with(path: &str, arguments: &[&str], limits: Limits) -> Result<String, Error> {
    let mut program = Command::new(path)
        .args(arguments)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Each return before its end kills it.
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => Error::Absent,
            _ => Error::Failed,
        })?;
    let output = program.stdout.take().ok_or(Error::Failed)?;
    let mut said = Vec::new();
    let ends = async {
        // One byte more shows that the output is too long.
        let mut output = output.take(limits.output + 1);
        output.read_to_end(&mut said).await.ok()?;
        if said.len() as u64 > limits.output {
            return None;
        }
        program.wait().await.ok()
    };
    match timeout(limits.time, ends).await {
        Ok(Some(status))
            if status.success()
                || limits.other_success.is_some() && status.code() == limits.other_success =>
        {
            Ok(String::from_utf8_lossy(&said).into_owned())
        }
        _ => Err(Error::Failed),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Instant;

    use super::*;

    const SHELL: &str = "/bin/sh";

    async fn shell(script: &str, limits: Limits) -> Result<String, Error> {
        read_with(SHELL, &["-c", script], limits).await
    }

    async fn read_with_code_of(script: &str, code: i32) -> Result<String, Error> {
        read_with_code(SHELL, &["-c", script], code).await
    }

    /// Waits until the system has no process with this ID, or only one that ended.
    async fn assert_killed(id: &str) {
        let start = Instant::now();
        let stat = Path::new("/proc").join(id).join("stat");
        while let Ok(stat) = std::fs::read_to_string(&stat) {
            if stat.contains(") Z ") {
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{id} still runs");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_program_has_no_environment_and_no_input() {
        let said = read_from("/usr/bin/env", &[]).await;
        assert_eq!(said, Ok(String::new()));
        let said = shell("cat; pwd; echo 'not here' >&2", LIMITS).await;
        assert_eq!(said, Ok("/\n".to_owned()));
    }

    #[tokio::test]
    async fn a_program_that_fails_has_no_output() {
        let absent = read_from("/usr/bin/no-such-program", &[]).await;
        assert_eq!(absent, Err(Error::Absent));
        assert_eq!(read_from("/etc/passwd", &[]).await, Err(Error::Failed));
        assert_eq!(shell("echo a; exit 3", LIMITS).await, Err(Error::Failed));
        assert_eq!(shell("kill -9 $$", LIMITS).await, Err(Error::Failed));
        let other = |script| read_with_code_of(script, 100);
        assert_eq!(other("echo a; exit 100").await, Ok("a\n".to_owned()));
        assert_eq!(other("echo a").await, Ok("a\n".to_owned()));
        for script in ["echo a; exit 1", "kill -9 $$"] {
            assert_eq!(other(script).await, Err(Error::Failed), "{script}");
        }
        let output = Limits {
            output: 4,
            ..LIMITS
        };
        assert_eq!(shell("printf abcd", output).await, Ok("abcd".to_owned()));
        assert_eq!(shell("printf abcde", output).await, Err(Error::Failed));
    }

    #[tokio::test]
    async fn a_program_that_hangs_or_never_stops_is_killed() {
        let folder = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        std::fs::create_dir(&folder).unwrap();
        for (number, script) in ["exec sleep 60", "exec cat /dev/zero"].iter().enumerate() {
            let file = folder.join(number.to_string());
            let script = format!("echo $$ > {}; {script}", file.display());
            let limits = Limits {
                time: Duration::from_millis(500),
                output: 1024 * 1024,
                other_success: None,
            };
            let start = Instant::now();
            assert_eq!(shell(&script, limits).await, Err(Error::Failed));
            assert!(start.elapsed() < Duration::from_secs(5), "{script}");
            assert_killed(std::fs::read_to_string(&file).unwrap().trim()).await;
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
