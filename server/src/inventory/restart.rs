//! What must start again so that no process uses an old version of a package. Only this file decides it, from the uses that an
//! Agent observed.

use std::collections::BTreeSet;

use infra_protocol::OldVersion;
use serde::{Deserialize, Serialize};

/// The C library of Ubuntu and Debian, and the one of the RHEL family. Every process uses it.
const C_LIBRARIES: [&str; 2] = ["libc6", "glibc"];
/// Without the end `.service`. A restart of one of these ends sessions, containers or the connection of other services.
/// `systemctl` refuses the one of `auditd` on the RHEL family.
const UNSAFE_SERVICES: [&str; 14] = [
    "auditd",
    "console-getty",
    "dbus",
    "dbus-broker",
    "docker",
    "display-manager",
    "gdm",
    "gdm3",
    "greetd",
    "lightdm",
    "lxdm",
    "sddm",
    "wdm",
    "xdm",
];
/// The start of the name of each login session.
const SESSIONS: [&str; 5] = [
    "user@",
    "getty@",
    "serial-getty@",
    "container-getty@",
    "sshd@",
];
/// The name for process 1. `systemctl daemon-reexec` starts it again without a stop of a service.
const SYSTEMD: &str = "systemd";

/// From the least to the most serious one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Needs {
    ServiceRestart,
    /// Infra cannot restart at least one of the processes safely.
    NoSafeRestart,
    Reboot,
    /// The Agent does not know which processes use an old version.
    Unknown,
}

/// The names are texts of a Machine, so a page shows them only as text.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Restart {
    pub needs: Needs,
    /// The services that can start again, without the end `.service`.
    pub services: BTreeSet<String>,
    /// The other services and processes.
    pub others: BTreeSet<String>,
    /// The kernel that runs is not the one of the next start. NOTE: the database keeps this, also from before this field.
    #[serde(default)]
    pub is_old_kernel: bool,
}

impl Restart {
    pub fn unknown() -> Self {
        Self::without_names(Needs::Unknown, false)
    }

    /// The end of a kernel that still runs.
    pub fn of_kernel() -> Self {
        Self::without_names(Needs::Reboot, true)
    }

    fn without_names(needs: Needs, is_old_kernel: bool) -> Self {
        Self {
            needs,
            services: BTreeSet::new(),
            others: BTreeSet::new(),
            is_old_kernel,
        }
    }

    /// The decision for one old version of a package, from all its uses.
    pub fn of<'a>(package: &str, uses: impl IntoIterator<Item = &'a OldVersion>) -> Self {
        let (mut services, mut others) = (BTreeSet::new(), BTreeSet::new());
        for one in uses {
            let (name, is_safe) = name_of(one);
            let names = if is_safe { &mut services } else { &mut others };
            names.insert(name.to_owned());
        }
        let needs = match (others.is_empty(), C_LIBRARIES.contains(&package)) {
            (true, _) => Needs::ServiceRestart,
            (false, true) => Needs::Reboot,
            (false, false) => Needs::NoSafeRestart,
        };
        Self {
            needs,
            services,
            others,
            is_old_kernel: false,
        }
    }

    /// What all of them need together. `None` without one.
    pub fn union<'a>(all: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        let both = |mut first: Self, next: Self| {
            first.is_old_kernel |= next.is_old_kernel;
            // The reboot for the kernel also ends each use that nobody knows.
            first.needs = if first.is_old_kernel {
                Needs::Reboot
            } else {
                first.needs.max(next.needs)
            };
            first.services.extend(next.services);
            first.others.extend(next.others);
            first
        };
        all.into_iter().cloned().reduce(both)
    }
}

/// The name for a person, and whether Infra can restart it safely.
fn name_of(one: &OldVersion) -> (&str, bool) {
    // Another program can be process 1 in a container.
    if one.is_first_process && one.process == SYSTEMD {
        return (SYSTEMD, true);
    }
    let Some(service) = &one.service else {
        return (&one.process, false);
    };
    let name = service.strip_suffix(".service").unwrap_or(service);
    let is_unsafe = one.runs_virtual_machines
        || UNSAFE_SERVICES.contains(&name)
        || SESSIONS.iter().any(|session| name.starts_with(session));
    (name, !is_unsafe)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A use by `nginx.service`, or by a process when the text is not the name of a service.
    pub fn used_by(name: &str) -> OldVersion {
        OldVersion {
            package: "libssl3t64".to_owned(),
            architecture: "amd64".to_owned(),
            version: Some("3.0-0".to_owned()),
            process: name.trim_end_matches(".service").to_owned(),
            service: name.ends_with(".service").then(|| name.to_owned()),
            runs_virtual_machines: false,
            is_first_process: false,
        }
    }

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    fn restart(needs: Needs, services: &[&str], others: &[&str]) -> Restart {
        Restart {
            needs,
            services: names(services),
            others: names(others),
            is_old_kernel: false,
        }
    }

    fn decide(package: &str, uses: &[&str]) -> Restart {
        let uses: Vec<_> = uses.iter().map(|name| used_by(name)).collect();
        Restart::of(package, &uses)
    }

    #[test]
    fn services_restart_and_each_other_process_does_not() {
        let services = decide("openssl", &["php-fpm.service", "nginx.service"]);
        let expected = restart(Needs::ServiceRestart, &["nginx", "php-fpm"], &[]);
        assert_eq!(services, expected);
        let both = decide("openssl", &["nginx.service", "qemu-kvm"]);
        let expected = restart(Needs::NoSafeRestart, &["nginx"], &["qemu-kvm"]);
        assert_eq!(both, expected);
        // Two processes of one service are one name.
        let twice = decide("openssl", &["nginx.service", "nginx.service"]);
        assert_eq!(twice.services, names(&["nginx"]));
    }

    #[test]
    fn some_services_have_no_safe_restart() {
        for name in [
            "auditd",
            "console-getty",
            "container-getty@1",
            "sshd@1-10.0.0.1:22-10.0.0.2:50000",
            "dbus",
            "dbus-broker",
            "docker",
            "gdm",
            "gdm3",
            "sddm",
            "lightdm",
            "user@1000",
            "getty@tty1",
            "serial-getty@ttyS0",
        ] {
            let service = format!("{name}.service");
            let expected = restart(Needs::NoSafeRestart, &[], &[name]);
            assert_eq!(decide("openssl", &[&service]), expected);
        }
        for name in ["dbus-org", "docker-registry", "user-runtime-dir@1000"] {
            let service = format!("{name}.service");
            let expected = restart(Needs::ServiceRestart, &[name], &[]);
            assert_eq!(decide("openssl", &[&service]), expected);
        }
    }

    #[test]
    fn a_service_with_a_virtual_machine_has_no_safe_restart() {
        let mut libvirtd = used_by("libvirtd.service");
        libvirtd.runs_virtual_machines = true;
        let expected = restart(Needs::NoSafeRestart, &[], &["libvirtd"]);
        assert_eq!(Restart::of("openssl", &[libvirtd]), expected);
    }

    #[test]
    fn the_first_process_is_systemd_and_can_start_again() {
        let first = |name| OldVersion {
            is_first_process: true,
            ..used_by(name)
        };
        let expected = restart(Needs::NoSafeRestart, &[], &["tini"]);
        assert_eq!(Restart::of("openssl", [&first("tini")]), expected);
        let first = first("systemd");
        let expected = restart(Needs::ServiceRestart, &["systemd"], &[]);
        assert_eq!(Restart::of("openssl", [&first]), expected);
        assert_eq!(Restart::of("libc6", [&first]), expected);
    }

    #[test]
    fn the_c_library_needs_a_reboot_only_with_a_process_that_cannot_restart() {
        for library in ["libc6", "glibc"] {
            let uses = ["cron.service", "dbus.service", "sshd.service"];
            let expected = restart(Needs::Reboot, &["cron", "sshd"], &["dbus"]);
            assert_eq!(decide(library, &uses), expected);
            let expected = restart(Needs::ServiceRestart, &["cron"], &[]);
            assert_eq!(decide(library, &["cron.service"]), expected);
        }
        let other = decide("libc6-dev", &["bash"]);
        assert_eq!(other.needs, Needs::NoSafeRestart);
    }

    #[test]
    fn several_versions_need_what_the_worst_one_needs() {
        let all = [
            decide("openssl", &["nginx.service"]),
            decide("libc6", &["cron.service", "bash"]),
            decide("openssl", &["nginx.service", "tool"]),
        ];
        let expected = restart(Needs::Reboot, &["cron", "nginx"], &["bash", "tool"]);
        assert_eq!(Restart::union(&all), Some(expected));
        assert_eq!(Restart::union([]), None);
        let unknown = Restart::unknown();
        let both = Restart::union([&unknown, &all[0]]).unwrap();
        assert_eq!(both.needs, Needs::Unknown);
        // A reboot ends all of them.
        let kernel = Restart::union([&both, &Restart::of_kernel()]).unwrap();
        assert_eq!((kernel.needs, kernel.is_old_kernel), (Needs::Reboot, true));
        assert_eq!(kernel.services, names(&["nginx"]));
    }
}
