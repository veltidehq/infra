//! One `infra-agent run` in a Machine: its sockets, its processor time and its log, all from `/proc` of the Machine.

use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::Identity;
use crate::TestResult;
use crate::machine_container::{Machine, PROGRAM};

const START: &str = "infra-agent run </dev/null >/agent.out 2>>/agent.log & echo $!";
const START_LIMIT: Duration = Duration::from_secs(20);
/// Linux counts the processor time in this unit.
const TICK: Duration = Duration::from_millis(10);
const ESTABLISHED: &str = "01";
const KINDS: [&str; 6] = ["tcp", "tcp6", "udp", "udp6", "raw", "raw6"];

/// One line of `/proc/net/<kind>`.
#[derive(Clone, Debug, PartialEq)]
pub struct Socket {
    kind: &'static str,
    /// Two hexadecimal digits: `01` is an open connection, and `0A` listens.
    state: String,
    remote_port: u16,
    inode: String,
}

impl Socket {
    fn read(kind: &'static str, line: &str) -> Option<Self> {
        let parts: Vec<_> = line.split_whitespace().collect();
        let (_, port) = parts.get(2)?.rsplit_once(':')?;
        Some(Self {
            kind,
            state: (*parts.get(3)?).to_owned(),
            remote_port: u16::from_str_radix(port, 16).ok()?,
            inode: (*parts.get(9)?).to_owned(),
        })
    }

    /// NOTE: a socket that listens has the remote port 0, and so has each UDP and raw one that waits for somebody.
    pub fn assert_only_to(&self, port: u16) {
        assert_eq!((self.kind, self.remote_port), ("tcp", port), "{self:?}");
        assert_ne!(self.state, "0A", "{self:?}");
    }
}

pub struct Running<'a> {
    machine: &'a Machine,
    process: String,
}

impl<'a> Running<'a> {
    /// Starts it as its service does, without a terminal. Its log goes on in the same file.
    pub fn start(machine: &'a Machine) -> TestResult<Self> {
        let process = machine.say(&["sh", "-c", START])?;
        Ok(Self { machine, process })
    }

    /// NOTE: nobody collects a process that ended here, so its folder in `/proc` can stay. Its program does not.
    pub fn is_there(&self) -> TestResult<bool> {
        let program = format!("/proc/{}/exe", self.process);
        let (_, said) = self.machine.attempt("root", &["readlink", &program])?;
        Ok(said.trim() == PROGRAM)
    }

    pub fn assert_is_there(&self) -> TestResult {
        assert!(self.is_there()?, "the Agent ended: {}", self.log()?);
        Ok(())
    }

    pub fn log(&self) -> TestResult<String> {
        self.machine.say(&["cat", "/agent.log"])
    }

    /// The number of lines of the log. Each one is JSON with the ID of the Machine, and none has a secret.
    pub fn log_lines(&self, identity: &Identity) -> TestResult<usize> {
        let log = self.log()?;
        // The positions and not the texts, because CodeQL refuses a secret in the output of a test too.
        for (position, secret) in identity.secrets()?.iter().enumerate() {
            assert!(!log.contains(secret), "the log has secret {position}");
        }
        for line in log.lines() {
            let read: Result<Value, _> = serde_json::from_str(line);
            assert!(read.is_ok_and(|line| line.is_object()), "{line}");
            assert!(line.contains(identity.text("machine_id")?), "{line}");
        }
        let output = self.machine.say(&["cat", "/agent.out"])?;
        assert_eq!(output, "", "the standard output");
        Ok(log.lines().count())
    }

    /// Each IP socket of this process, and of no other one of this computer.
    pub fn sockets(&self) -> TestResult<Vec<Socket>> {
        self.assert_is_there()?;
        let own = format!(
            "for one in /proc/{}/fd/*; do readlink $one; done",
            self.process
        );
        // A file that closes at the same time makes the last `readlink` fail.
        let (_, own) = self.machine.attempt("root", &["sh", "-c", &own])?;
        let mut found = Vec::new();
        for kind in KINDS {
            let file = format!("/proc/{}/net/{kind}", self.process);
            let lines = self.machine.say(&["cat", &file])?;
            let sockets = lines.lines().filter_map(|line| Socket::read(kind, line));
            found.extend(sockets.filter(|one| own.contains(&format!("socket:[{}]", one.inode))));
        }
        Ok(found)
    }

    /// Waits for an open connection to this port that is not the one `before`.
    pub fn wait_for_connection(
        &self,
        port: u16,
        before: Option<&Socket>,
        limit: Duration,
    ) -> TestResult<Socket> {
        let begin = Instant::now();
        loop {
            let mut sockets = self.sockets()?.into_iter();
            let found = sockets.find(|one| {
                one.state == ESTABLISHED
                    && one.remote_port == port
                    && before.is_none_or(|before| before.inode != one.inode)
            });
            if let Some(found) = found {
                return Ok(found);
            }
            let log = self.log()?;
            assert!(begin.elapsed() < limit, "no connection in time: {log}");
            sleep(Duration::from_millis(200));
        }
    }

    /// The Server holds the request on this connection. It ends each other one at once.
    pub fn assert_keeps(&self, connection: &Socket, time: Duration) -> TestResult {
        let begin = Instant::now();
        while begin.elapsed() < time {
            let sockets = self.sockets()?;
            for socket in &sockets {
                socket.assert_only_to(connection.remote_port);
            }
            let is_open = sockets.contains(connection);
            assert!(is_open, "the connection ended: {}", self.log()?);
        }
        Ok(())
    }

    /// Waits until the Server holds a request of this Agent. The connection of a report ends before that.
    pub fn wait_for_held_request(&self, port: u16) -> TestResult<Socket> {
        let begin = Instant::now();
        loop {
            let connection = self.wait_for_connection(port, None, START_LIMIT)?;
            let found = Instant::now();
            while self.sockets()?.contains(&connection) {
                if found.elapsed() > Duration::from_secs(3) {
                    self.assert_keeps(&connection, Duration::ZERO)?;
                    return Ok(connection);
                }
            }
            let log = self.log()?;
            assert!(begin.elapsed() < START_LIMIT, "nothing is held: {log}");
        }
    }

    /// The time that this process used a processor.
    pub fn processor_time(&self) -> TestResult<Duration> {
        let file = format!("/proc/{}/stat", self.process);
        let line = self.machine.say(&["cat", &file])?;
        // The name of the program can have spaces, and it ends with the last bracket.
        let (_, numbers) = line.rsplit_once(')').ok_or("no process")?;
        let numbers: Vec<_> = numbers.split_whitespace().collect();
        // The time in the program and the time in the system.
        let [user, system] = [11, 12].map(|place| numbers.get(place).copied());
        let user: u32 = user.ok_or("no time")?.parse()?;
        let system: u32 = system.ok_or("no time")?.parse()?;
        let ticks = user + system;
        Ok(TICK * ticks)
    }

    /// Stops it as systemd does, and waits for its end.
    pub fn stop(self) -> TestResult {
        self.machine
            .say(&["sh", "-c", &format!("kill {}", self.process)])?;
        let begin = Instant::now();
        while self.is_there()? {
            assert!(begin.elapsed() < Duration::from_secs(3), "it does not stop");
        }
        Ok(())
    }
}
