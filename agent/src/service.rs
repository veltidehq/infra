//! The service of the package, which `join` starts when systemd runs on this Machine.

use std::path::Path;
use std::process::{Command, Stdio};

/// systemd makes this folder at its start, as `sd_booted` checks it.
const SYSTEMD_RUNS: &str = "/run/systemd/system";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SERVICE: &str = "infra-agent.service";
/// For a person. The Agent does not run then.
pub const START_COMMAND: &str = "sudo systemctl enable --now infra-agent";
pub const STOP_COMMAND: &str = "sudo systemctl stop infra-agent";

pub enum Started {
    Yes,
    NoSystemd,
    /// What `systemctl` said.
    Failed(String),
}

/// Starts the service now and at each start of the Machine. NOTE: `enable --now` keeps an Agent that still runs with an
/// older identity, and its lock does not stop this join when somebody deleted the whole folder.
pub fn start() -> Started {
    if !Path::new(SYSTEMD_RUNS).is_dir() {
        return Started::NoSystemd;
    }
    for verb in ["enable", "restart"] {
        let mut systemctl = Command::new(SYSTEMCTL);
        let cause = match systemctl
            .args([verb, SERVICE])
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) if output.status.success() => continue,
            Ok(output) => String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            Err(error) => format!("{SYSTEMCTL}: {error}"),
        };
        return Started::Failed(cause);
    }
    Started::Yes
}
