//! One test for each system: install, join, report, an old version in use, a removed package in use, another kernel, holds, the next kernel, a reboot, a crash, an upgrade and a removal.

mod kernel;
mod old_version;
mod packages;
mod removed_package;
mod selinux;

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::time::sleep;
use uuid::Uuid;

use crate::TestResult;
use crate::machine_container::{IDENTITY, new_proof, package};
use crate::running_infra::{Browser, Infra};
use crate::virtual_machine::{ADDRESS_OF_INFRA, VirtualMachine};

/// How a system installs its packages.
#[derive(Clone, Copy, PartialEq)]
pub enum Family {
    Deb,
    Rpm,
}

const OLDER: &str = "UPDATE inventory.inventories SET reported_at = now() - interval '1 hour'";
const IS_NEW: &str =
    "SELECT count(*) FROM inventory.inventories WHERE reported_at > now() - interval '30 minutes'";
const MACHINE: &str = "SELECT id FROM machines.machines";
const HARDWARE: &str = "SELECT coalesce(hardware_id::text, 'none') FROM machines.machines";
/// `start.sh` gives it to the firmware of each virtual machine.
const HARDWARE_ID: &str = "6b1f0c52-7f5e-4c0a-9d43-2f8a51e7c690";
/// Without KVM, `dnf` needs some seconds for each question.
const REPORT_LIMIT: Duration = Duration::from_secs(300);
/// The service waits 30 s before it starts a program again that ended.
const RESTART_LIMIT: Duration = Duration::from_secs(120);
const PROCESS: &str = "systemctl show --property=MainPID --value infra-agent";
/// No other program may use the packages or change the lists during the test.
const QUIET: &str = "systemctl stop dnf-makecache.timer dnf-automatic.timer apt-daily.timer apt-daily-upgrade.timer \
    apt-daily.service apt-daily-upgrade.service unattended-upgrades.service 2> /dev/null; true";
/// A copy of the kernel with another name, so that the choice of its entry is visible.
const SECOND_KERNEL: &str = "9.9.9-infra-test";
const ADD_KERNEL: &str = "set -e
kernel=\"$(uname -r)\"
cp \"/boot/vmlinuz-$kernel\" /boot/vmlinuz-9.9.9-infra-test
grubby --add-kernel=/boot/vmlinuz-9.9.9-infra-test --title=infra-test --copy-default --initrd=\"/boot/initramfs-$kernel.img\"
grubby --set-default=/boot/vmlinuz-9.9.9-infra-test";

/// A Server, and a virtual machine whose Agent joined it.
struct Site {
    infra: Infra,
    browser: Browser,
    machine: VirtualMachine,
    family: Family,
}

impl Site {
    /// What the page of the Machine gets, after a report that is newer than the last `make_due`.
    async fn next_report(&mut self) -> TestResult<Value> {
        let begin = Instant::now();
        while self.infra.database.number(IS_NEW).await? == 0 {
            if begin.elapsed() > REPORT_LIMIT {
                let log = self
                    .machine
                    .say("journalctl --unit infra-agent --no-pager")?;
                return Err(format!("no report in time: {log}").into());
            }
            sleep(Duration::from_secs(1)).await;
        }
        let id: Uuid = sqlx::query_scalar(MACHINE)
            .fetch_one(&self.infra.database.pool)
            .await?;
        let path = format!("/api/v1/machines/{id}/inventory");
        let answer = self.browser.get(&path).await?;
        assert_eq!(answer.status, 200, "{answer:?}");
        Ok(answer.json()?["report"].clone())
    }

    /// A new start of the Agent asks for work at once, and the Server then wants a report.
    async fn report_now(&mut self) -> TestResult<Value> {
        self.infra.database.change(OLDER).await?;
        self.machine.say("systemctl restart infra-agent")?;
        self.next_report().await
    }

    /// Waits until systemd runs the Agent with another process than `before`, and gives its ID.
    async fn new_process(&self, before: &str) -> TestResult<String> {
        let begin = Instant::now();
        loop {
            let process = self.machine.say(PROCESS)?;
            if process != "0" && process != before {
                return Ok(process);
            }
            assert!(begin.elapsed() < RESTART_LIMIT, "systemd starts no Agent");
            sleep(Duration::from_secs(1)).await;
        }
    }

    /// The system runs as before: the Agent works, and SELinux still refuses what it must.
    fn assert_runs(&self, step: &str) -> TestResult {
        let state = self.machine.say("systemctl is-active infra-agent")?;
        assert_eq!(state, "active", "{step}");
        self.assert_selinux(step)
    }

    fn assert_selinux(&self, step: &str) -> TestResult {
        if self.family == Family::Rpm {
            selinux::assert_enforces_without_a_refusal(&self.machine, step)?;
        }
        Ok(())
    }
}

/// `id` is the `ID` in the `os-release` of the system.
pub async fn works_on(id: &str, family: Family, image: &Path) -> TestResult {
    let infra = Infra::start(&format!("machine_{id}")).await?;
    let (browser, proof) = new_proof(&infra).await?;
    let machine = VirtualMachine::start(image, "vm-01")?;
    machine.attempt(QUIET)?;
    if family == Family::Rpm {
        selinux::enforce(&machine)?;
    }
    packages::prepare(&machine, id, family)?;
    let mut site = Site {
        infra,
        browser,
        machine,
        family,
    };

    let (ending, install, upgrade, remove) = match family {
        Family::Deb => (
            "deb",
            "dpkg --install /root/package.deb",
            "dpkg --install /root/package.deb",
            "dpkg --remove infra-agent",
        ),
        Family::Rpm => (
            "rpm",
            "rpm --install /root/package.rpm",
            "rpm --upgrade --force /root/package.rpm",
            "rpm --erase infra-agent",
        ),
    };
    let package = package(ending)?;
    site.machine
        .copy_in(&package, &format!("/root/package.{ending}"))?;
    std::fs::remove_file(package)?;
    site.machine.say(install)?;
    // Without an identity, the installation starts nothing.
    let (_, state) = site.machine.attempt("systemctl is-active infra-agent")?;
    assert_eq!(state, "inactive", "after the installation");
    site.assert_selinux("installation")?;

    let (_, port) = site.infra.agent_port.rsplit_once(':').ok_or("no port")?;
    let join = format!("infra-agent join {ADDRESS_OF_INFRA}:{port}");
    let (code, said) = site.machine.attempt_with(&join, &format!("{proof}\n"))?;
    assert_eq!(code, Some(0), "the join failed");
    assert_eq!(said, "This Machine joined Infra as vm-01.");
    let hardware = site.infra.database.text(HARDWARE).await?;
    assert_eq!(hardware, HARDWARE_ID, "the firmware");
    let report = site.next_report().await?;
    site.assert_runs("join")?;
    assert_eq!(report["system"]["id"], id);
    assert_eq!(report["cannot_update"], Value::Null);
    assert_eq!(report["system"]["is_image_based"], false);
    assert_eq!(report["gaps"], json!([]));
    assert_eq!(report["virtual_machines"], 0);
    let kernel = site.machine.say("uname -r")?;
    assert_eq!(report["running_kernel"], json!(kernel));
    assert_eq!(report["next_kernel"], json!(kernel));
    let boot = site.machine.say("cat /proc/sys/kernel/random/boot_id")?;
    assert_eq!(report["boot_id"], json!(boot));
    let services = report["services"].as_array().ok_or("no services")?;
    for (name, sub_state) in [
        ("infra-agent.service", "running"),
        ("systemd-journald.service", "running"),
    ] {
        let expected = json!({"name": name, "state": "active", "sub_state": sub_state});
        assert!(services.contains(&expected), "{name}");
    }
    packages::assert_same(&site.machine, family, &report, &[])?;
    packages::assert_vendor(&report)?;
    packages::assert_sources(&site.infra).await?;
    packages::assert_age_of_lists(&site.infra, family).await?;
    packages::assert_repository_version(&site.machine, id, &report)?;

    old_version::is_reported(&mut site).await?;
    removed_package::is_reported(&mut site).await?;
    let kernel = kernel::needs_a_reboot(&mut site).await?;
    let boot = site.machine.say("cat /proc/sys/kernel/random/boot_id")?;
    let held = packages::hold(&site.machine, family)?;
    if family == Family::Rpm {
        site.machine.say(ADD_KERNEL)?;
    }
    let report = site.report_now().await?;
    packages::assert_same(&site.machine, family, &report, &held)?;
    let next = if family == Family::Rpm {
        SECOND_KERNEL
    } else {
        &kernel
    };
    assert_eq!(report["next_kernel"], next);
    if family == Family::Rpm {
        site.machine.say("grub2-reboot 1")?;
        let report = site.report_now().await?;
        let gap = json!([{"part": "next_kernel", "reason": "own_choice"}]);
        assert_eq!(report["gaps"], gap);
        site.machine.say("grub2-editenv - unset next_entry")?;
    }
    site.assert_runs("report")?;

    // The Agent that runs now must not send the report that the one after the reboot has to send.
    site.machine.say("systemctl stop infra-agent")?;
    site.infra.database.change(OLDER).await?;
    let new_boot = site.machine.reboot()?;
    assert_ne!(new_boot, boot);
    let report = site.next_report().await?;
    assert_eq!(report["boot_id"], json!(new_boot));
    assert_eq!(report["next_kernel"], next);
    assert_eq!(report["gaps"], json!([]));
    // The system really started the entry that the report had named.
    let started = site.machine.say("cat /proc/cmdline")?;
    assert!(started.contains(&format!("vmlinuz-{next}")), "{started}");
    site.assert_runs("reboot")?;

    let process = site.machine.say(PROCESS)?;
    site.machine.say(&format!("kill -9 {process}"))?;
    let after_crash = site.new_process(&process).await?;
    site.assert_runs("crash")?;
    site.machine.say(upgrade)?;
    site.new_process(&after_crash).await?;
    site.report_now().await?;
    site.assert_runs("upgrade")?;

    site.machine.say(remove)?;
    for rest in ["pgrep -x infra-agent", "test -e /usr/bin/infra-agent"] {
        let (code, said) = site.machine.attempt(rest)?;
        assert_eq!(code, Some(1), "after the removal: {rest}: {said}");
    }
    site.machine.say(&format!("test -s {IDENTITY}"))?;
    site.assert_selinux("removal")?;
    site.infra.stop_without_a_secret_in_the_log(&[proof]).await
}
