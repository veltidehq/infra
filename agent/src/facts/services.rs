//! The services of systemd with their states.

use std::path::Path;

use infra_protocol::{Fact, Reason, Service, clean};

use crate::program::read_from;

/// systemd makes this folder at its start, as `sd_booted` checks it.
const SYSTEMD_RUNS: &str = "/run/systemd/system";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// NOTE: `show` also works with systemd 239. Its `list-units` has no output for programs. Without `--all`, a service that
/// somebody stopped is not there.
const SHOW: [&str; 4] = [
    "show",
    "--all",
    "--property=Id,LoadState,ActiveState,SubState",
    "*.service",
];
/// Another service names this one, and nobody installed it.
const NOT_INSTALLED: &str = "not-found";

pub async fn read() -> Fact<Vec<Service>> {
    if !Path::new(SYSTEMD_RUNS).is_dir() {
        return Fact::Unknown(Reason::NoSystemd);
    }
    match read_from(SYSTEMCTL, &SHOW).await {
        Ok(said) => Fact::of_list(services(&said)),
        Err(_) => Fact::Unknown(Reason::Failed),
    }
}

/// One block of lines for each service, with an empty line between two.
fn services(said: &str) -> Vec<Service> {
    let service = |block: &str| {
        let field = |name: &str| {
            let mut lines = block.lines();
            lines.find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        };
        let is_installed = field("LoadState")? != NOT_INSTALLED;
        is_installed.then_some(Service {
            name: clean(field("Id")?),
            state: clean(field("ActiveState")?),
            sub_state: clean(field("SubState")?),
        })
    };
    said.split("\n\n").filter_map(service).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_installed_service_has_its_state() {
        let said = "Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\n\
            Id=auditd.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n\n\
            SubState=failed\nActiveState=failed\nLoadState=loaded\nId=a\\x2db@1.service\n";
        let expected = [
            ["ssh.service", "active", "running"],
            ["a\\x2db@1.service", "failed", "failed"],
        ];
        let expected = expected.map(|[name, state, sub_state]| Service {
            name: name.to_owned(),
            state: state.to_owned(),
            sub_state: sub_state.to_owned(),
        });
        assert_eq!(services(said), expected);
        assert_eq!(services(""), []);
        assert_eq!(services("Id=ssh.service\nLoadState=loaded\n"), []);
    }
}
