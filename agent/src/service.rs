//! The service of the package, which `join` starts when systemd runs on this Machine.

use std::path::Path;
use std::process::{Command, Stdio};

/// systemd makes this folder at its start, as `sd_booted` checks it.
const SYSTEMD_RUNS: &str = "/run/systemd/system";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const START: [&str; 3] = ["enable", "--now", "infra-agent.service"];
/// The same for a person.
pub const START_COMMAND: &str = "sudo systemctl enable --now infra-agent";
pub const STOP_COMMAND: &str = "sudo systemctl stop infra-agent";

pub enum Started {
    Yes,
    NoSystemd,
    /// What `systemctl` said.
    Failed(String),
}

/// Starts the service now and at each start of the Machine.
pub fn start() -> Started {
    if !Path::new(SYSTEMD_RUNS).is_dir() {
        return Started::NoSystemd;
    }
    let mut systemctl = Command::new(SYSTEMCTL);
    match systemctl.args(START).stdin(Stdio::null()).output() {
        Ok(output) if output.status.success() => Started::Yes,
        Ok(output) => Started::Failed(String::from_utf8_lossy(&output.stderr).trim().to_owned()),
        Err(error) => Started::Failed(format!("{SYSTEMCTL}: {error}")),
    }
}
