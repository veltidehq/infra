//! SELinux in enforcing mode: the Agent works with it, and it never refuses something to the Agent or to its programs.

use crate::TestResult;
use crate::virtual_machine::VirtualMachine;

/// Amazon Linux starts in the permissive mode. The file is for the next starts.
const ENFORCE: &str =
    "sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config && setenforce 1";
/// Each refusal since the first start. `ausearch` ends with 1 when there is none.
const REFUSALS: &str = "test -s /var/log/audit/audit.log &&
    { ausearch --input-logs --message AVC,USER_AVC,SELINUX_ERR --raw 2> /dev/null || test $? = 1; }";
/// What a line about the Agent has: its domain, which systemd gives it, its own files, or one of its programs.
const OF_THE_AGENT: [&str; 8] = [
    "unconfined_service_t",
    "infra-agent",
    "comm=\"rpm\"",
    "comm=\"dnf",
    "comm=\"grubby",
    "comm=\"systemctl\"",
    "comm=\"snap\"",
    "comm=\"python3",
];

pub fn enforce(machine: &VirtualMachine) -> TestResult {
    machine.say(ENFORCE)?;
    Ok(())
}

pub fn assert_enforces_without_a_refusal(machine: &VirtualMachine, step: &str) -> TestResult {
    assert_eq!(machine.say("getenforce")?, "Enforcing", "{step}");
    let refusals = machine.say(REFUSALS)?;
    let of_the_agent = |line: &&str| OF_THE_AGENT.iter().any(|part| line.contains(part));
    let refusals: Vec<_> = refusals.lines().filter(of_the_agent).collect();
    assert_eq!(refusals, [""; 0], "{step}");
    Ok(())
}
