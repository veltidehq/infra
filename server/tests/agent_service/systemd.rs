//! The service in the packages, and each call of `systemctl` by `join`, an installation, an upgrade and a removal.
//! NOTE: a program of the test notes the calls. Only the virtual machines of Story 1.9 have the real systemd.

use super::{COUNTED, Identity};
use crate::TestResult;
use crate::machine_container::{
    IDENTITY, Machine, PROGRAM, ROCKY_LINUX, SERVICE, UBUNTU, new_proof,
};
use crate::running_infra::Infra;

const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// Each line of this file is a word that fails.
const FAILS: &str = "/systemctl.fails";
/// At the start of the service, the Agent needs the file, and the lock that `join` had.
const PRETEND_SYSTEMCTL: &str = "#!/bin/sh
echo \"$*\" >> /systemctl.calls
case \"$1\" in restart)
    test -s /var/lib/infra-agent/identity.json && echo 'the identity is there' >> /systemctl.calls
    flock --nonblock /var/lib/infra-agent true && echo 'the lock is free' >> /systemctl.calls
esac
grep -q -x -e \"$1\" /systemctl.fails 2>/dev/null || exit 0
echo 'a pretend cause' >&2
exit 1
";
/// systemd reads no service, and the service does not start and does not stop.
const NO_START: &str = "daemon-reload\nrestart\ntry-restart\ndisable\n";
/// What a person must read when the service does not start.
const CAUSE: &str = "a pretend cause";
const RELOAD: &str = "daemon-reload";
const RESTART: &str = "try-restart infra-agent.service";
const DISABLE: &str = "disable --now infra-agent.service";
/// A restart and not only a start, because an Agent with an older identity can still run.
const START: [&str; 4] = [
    "enable infra-agent.service",
    "restart infra-agent.service",
    "the identity is there",
    "the lock is free",
];
const START_COMMAND: &str = "sudo systemctl enable --now infra-agent";
/// All that the service says, with its section, because systemd ignores a line in another one. One more line can stop the
/// restarts, or the renewal, which writes the identity. The README says why there is no sandbox.
const LINES: [[&str; 2]; 6] = [
    ["[Unit]", "After=network.target"],
    [
        "[Unit]",
        "ConditionPathExists=/var/lib/infra-agent/identity.json",
    ],
    ["[Service]", "ExecStart=/usr/bin/infra-agent run"],
    ["[Service]", "Restart=always"],
    ["[Service]", "RestartSec=30"],
    ["[Install]", "WantedBy=multi-user.target"],
];

/// A Machine that looks as if systemd runs on it.
fn machine_with_systemd(image: &str, name: &str) -> TestResult<Machine> {
    let machine = Machine::without_package(image, name)?;
    machine.say(&["mkdir", "-p", "/run/systemd/system"])?;
    machine.write(SYSTEMCTL, PRETEND_SYSTEMCTL)?;
    machine.say(&["chmod", "755", SYSTEMCTL])?;
    Ok(machine)
}

/// Each setting of the service with its section, without the two that only a person reads.
fn with_sections(service: &str) -> Vec<[&str; 2]> {
    let mut section = "";
    let lines = service.lines().filter_map(|line| {
        if line.starts_with('[') {
            section = line;
        }
        let is_setting = !line.is_empty()
            && !["[", "#", ";", "Description=", "Documentation="]
                .iter()
                .any(|one| line.starts_with(one));
        is_setting.then_some([section, line])
    });
    lines.collect()
}

/// Each call since the last question.
fn calls(machine: &Machine) -> TestResult<Vec<String>> {
    let calls = machine.say(&["sh", "-c", "touch /systemctl.calls; cat /systemctl.calls"])?;
    machine.write("/systemctl.calls", "")?;
    Ok(calls.lines().map(str::to_owned).collect())
}

/// With more than one thread, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_the_package_and_the_join_control_the_service() -> TestResult {
    let infra = Infra::start("service").await?;
    let (_, proof) = new_proof(&infra).await?;
    for (number, image, name, ending, [install, upgrade, remove]) in [
        (
            1,
            UBUNTU,
            "web-01",
            "deb",
            [
                &["dpkg", "--install"][..],
                &["dpkg", "--install", "/package.deb"],
                &["dpkg", "--remove", "infra-agent"],
            ],
        ),
        (
            5,
            ROCKY_LINUX,
            "db-01",
            "rpm",
            [
                &["rpm", "--install"][..],
                &["rpm", "--upgrade", "--force", "/package.rpm"],
                &["rpm", "--erase", "infra-agent"],
            ],
        ),
    ] {
        let machine = machine_with_systemd(image, name)?;
        machine.install(ending, install)?;
        // `try-restart` does nothing for a service that does not run, so the installation starts nothing.
        assert_eq!(calls(&machine)?, [RELOAD, RESTART], "{ending}: install");
        let service = machine.say(&["cat", SERVICE])?;
        assert_eq!(with_sections(&service), LINES, "{ending}");

        let joined = format!("This Machine joined Infra as {name}.");
        let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
        assert_eq!((code, said.trim()), (Some(0), joined.as_str()));
        assert_eq!(calls(&machine)?, START, "{ending}: join");
        let identity = Identity::read(&machine)?;

        machine.say(upgrade)?;
        assert_eq!(calls(&machine)?, [RELOAD, RESTART], "{ending}: upgrade");
        machine.say(remove)?;
        let mut stopped = calls(&machine)?;
        // A removal can also tell systemd that the file is gone.
        stopped.retain(|call| call != RELOAD);
        assert_eq!(stopped, [DISABLE], "{ending}: removal");
        for gone in [PROGRAM, SERVICE] {
            let (code, _) = machine.attempt("root", &["test", "-e", gone])?;
            assert_eq!(code, Some(1), "{ending}: {gone} stays");
        }
        let is_same = Identity::read(&machine)? == identity;
        assert!(is_same, "{ending}: the removal changed the identity");

        // After a new installation, the message has the command that starts the service, and the join changes nothing.
        machine.install(ending, install)?;
        calls(&machine)?;
        let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
        assert_eq!(code, Some(1), "{ending}: {said}");
        assert!(said.contains(START_COMMAND), "{ending}: {said}");
        assert_eq!(calls(&machine)?, [""; 0], "{ending}: a second join");
        assert_eq!(infra.database.number(COUNTED).await?, number);

        // A service that does not start: the Machine joined, and the person gets the command.
        machine.say(&["rm", IDENTITY])?;
        machine.write(FAILS, NO_START)?;
        let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
        assert_eq!(code, Some(1), "{ending}: {said}");
        assert!(said.contains(&joined), "{ending}: {said}");
        assert!(said.contains(START_COMMAND), "{ending}: {said}");
        assert!(said.contains(CAUSE), "{ending}: {said}");
        assert_eq!(calls(&machine)?, START, "{ending}: a failed start");
        let is_new = Identity::read(&machine)? != identity;
        assert!(is_new, "{ending}: the identity of the second join");
        assert_eq!(infra.database.number(COUNTED).await?, number + 1);

        // The same for a service that only starts now, and not at the next start of the Machine.
        machine.say(&["rm", IDENTITY])?;
        machine.write(FAILS, "enable\n")?;
        let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
        assert_eq!(code, Some(1), "{ending}: {said}");
        assert!(said.contains(START_COMMAND), "{ending}: {said}");
        assert!(said.contains(CAUSE), "{ending}: {said}");
        assert_eq!(calls(&machine)?, START[..1], "{ending}: a failed enable");

        // The same for a `systemctl` that cannot start at all.
        machine.say(&["rm", IDENTITY])?;
        machine.say(&["chmod", "644", SYSTEMCTL])?;
        let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
        assert_eq!(code, Some(1), "{ending}: {said}");
        for part in [&joined, START_COMMAND, SYSTEMCTL] {
            assert!(said.contains(part), "{ending}: {said}");
        }
        machine.say(&["chmod", "755", SYSTEMCTL])?;
        machine.write(FAILS, NO_START)?;

        // It also keeps no package on the Machine that is half installed or that nobody can remove.
        machine.say(upgrade)?;
        assert_eq!(calls(&machine)?, [RELOAD, RESTART], "{ending}: upgrade");
        machine.say(remove)?;
        assert!(calls(&machine)?.contains(&DISABLE.to_owned()), "{ending}");
        let (code, _) = machine.attempt("root", &["test", "-e", PROGRAM])?;
        assert_eq!(code, Some(1), "{ending}: the package stays");

        // `systemctl` can be there without systemd, for example in an image. Then nobody calls it.
        machine.say(&["rm", "-r", "/run/systemd/system"])?;
        machine.install(ending, install)?;
        machine.say(remove)?;
        assert_eq!(calls(&machine)?, [""; 0], "{ending}: without systemd");
    }
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}
