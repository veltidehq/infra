//! The report of the real Agent on the RHEL family and Amazon Linux: real packages of the vendor, packages of a repository
//! of the test, and the systems that Infra cannot update.
//! NOTE: a container has no SELinux, no systemd and no boot menu. `machine_systems.rs` has the tests on real machines.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use uuid::Uuid;

use super::joined_machine_with;
use super::report::{FACTS, MARK, OLDER, packages, reported, shell, source_of_the_update};
use crate::TestResult;
use crate::machine_container::{
    ALMALINUX, AMAZON_LINUX, AMAZON_LINUX_2, FEDORA, Machine, ORACLE_LINUX, RHEL, ROCKY_LINUX,
};
use crate::rpm_packages::{self, INSTALLED, UPDATES};

const INSTALL: [&str; 2] = ["rpm", "--install"];
const BUILD: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/rpm_packages/build.sh");
const BUILD_TOOLS: &str =
    "unset HTTPS_PROXY; dnf --quiet --assumeyes install rpm-build createrepo_c";
const EXAMPLE: &str = "Example Ltd";
/// Before the first `dnf makecache`, as in a new image.
const NO_LISTS: &str = "rm -rf /var/cache/dnf";
/// The installed packages of the test, and its repository with the newer versions.
const REPOSITORY: &str = "set -e
unset HTTPS_PROXY
rpm --install /repo/*.rpm
printf '[example]\\nname=do-not-send-me\\nbaseurl=file:///repo/offered\\ngpgcheck=0\\nenabled=1\\nexcludepkgs=excluded\\n' > /etc/yum.repos.d/example.repo
printf '[preferred]\\nname=preferred\\nbaseurl=file:///repo/preferred\\ngpgcheck=0\\npriority=1\\n' > /etc/yum.repos.d/preferred.repo
mkdir -p /etc/dnf/plugins
printf '[main]\\nenabled = 1\\nlocklist = /etc/dnf/plugins/versionlock.list\\n' > /etc/dnf/plugins/versionlock.conf
printf '# do-not-send-me\\nlocked-0:1.0-1.*\\n!barred-0:2.0-1*\\n' > /etc/dnf/plugins/versionlock.list
command -v find > /dev/null || dnf --quiet --assumeyes install findutils
";
/// The images have no `grubby`. EPEL has a `dpkg` that knows no package, and the Agent must then ask `rpm` all the same.
const PROGRAMS: &str = "set -e
printf '#!/bin/sh\\ntrue\\n' > /usr/bin/dpkg-query
printf '#!/bin/sh\\necho \"$*\" >> /grubby.calls\\ncat /grubby.says\\n' > /usr/sbin/grubby
chmod 755 /usr/bin/dpkg-query /usr/sbin/grubby
echo /boot/vmlinuz-5.14.0-611.el9.x86_64 > /grubby.says
mkdir -p /boot/grub2
printf 'saved_entry=do-not-send-me\\n' > /boot/grub2/grubenv
";
/// NOTE: the lists of the vendor come from the network, as on a real Machine. The proxy is only for the Agent, and it is not there.
const LISTS: &str = "unset HTTPS_PROXY; dnf --quiet makecache && sleep 1 && touch /before";
/// Version 8 and 9 have real modules. This package is small and has the epoch 1.
const MODULE: &str = "unset HTTPS_PROXY; dnf --quiet --assumeyes module enable nginx:1.24 &&
    dnf --quiet --assumeyes install nginx-filesystem";
/// Each file that changed since `/before`. The database of `rpm` has an index in shared memory, which each question changes.
const CHANGED: &str = "find / -xdev -type f -newer /before ! -path '/agent.*' ! -path '/grubby.calls' ! -path '/proc/*' \
    ! -path '/sys/*' ! -path '/dev/*' ! -name 'rpmdb.sqlite-shm' ! -name '__db.00?'";
/// A repository without a list, so nobody knows if it has an update.
const LOST: &str = "printf '[lost]\\nname=lost\\nbaseurl=file:///lost\\ngpgcheck=0\\n' > /etc/yum.repos.d/lost.repo";
const BROKEN: &str = "ln -sf /usr/bin/false /usr/bin/rpm
echo /boot/vmlinuz-5.14.0-611.el9.x86_64 > /grubby.says
printf 'next_entry=1\\n' > /boot/grub2/grubenv";

/// Builds the packages of the test in a container, and gives the folder with them.
fn build() -> TestResult<PathBuf> {
    let builder = Machine::without_package(ORACLE_LINUX, "builder")?;
    shell(&builder, BUILD_TOOLS)?;
    builder.copy_in(Path::new(BUILD), "/build.sh")?;
    builder.say(&["bash", "/build.sh"])?;
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repo-{}", Uuid::now_v7()));
    builder.copy_out("/repo", &folder)?;
    Ok(folder)
}

/// Each package of the test as the page gets it. `twice` has two versions, so it is not here.
fn expected(name: &str) -> Value {
    let mut package = json!({
        "name": name, "version": "1.0-1", "architecture": "noarch", "source": format!("{name}-source"),
        "module_stream": null, "origins": [EXAMPLE], "is_held": false, "offered_version": "2.0-1",
        "not_assessed": "other_source",
    });
    let mut set = |field: &str, value: Value| package[field] = value;
    match name {
        "offered" => {
            set("version", json!("1:1.0-1"));
            set("offered_version", json!("1:2.0-1"));
        }
        "locked" | "barred" | "excluded" => set("is_held", json!(true)),
        // The newer `moved` is only for one architecture, and it is still the update of this one.
        "moved" => {}
        // `dnf` installs the one of the repository with the priority, and another one has a newer version.
        "ranked" => set("offered_version", json!("1.5-1")),
        "modular" => {
            set("module_stream", json!("stream:1.24"));
            set("offered_version", Value::Null);
        }
        // Without a vendor, the other package of its source decides.
        "replaced" => {
            set("source", json!("offered-source"));
            set("origins", json!([]));
            set("offered_version", Value::Null);
        }
        _ => {
            set("origins", json!([]));
            set("offered_version", Value::Null);
            set("not_assessed", json!("unknown_source"));
        }
    }
    package
}

fn is_of_the_test(package: &Value) -> bool {
    package["origins"] == json!([EXAMPLE])
        || ["replaced", "lone", "infra-agent"]
            .iter()
            .any(|name| package["name"] == *name)
}

/// With more than one thread, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_an_agent_reports_the_packages_of_rpm() -> TestResult {
    let repository = build()?;
    for (id, image, has_modules) in [
        ("rocky", ROCKY_LINUX, true),
        ("almalinux", ALMALINUX, false),
        ("ol", ORACLE_LINUX, true),
        ("amzn", AMAZON_LINUX, false),
        ("rhel", RHEL, true),
    ] {
        let test = format!("report_{id}");
        let (infra, mut browser, proof, machine) =
            joined_machine_with(&test, image, "rpm", &INSTALL).await?;
        shell(&machine, NO_LISTS)?;
        let report = reported(&infra, &mut browser, &machine).await?;
        assert_eq!(report["system"]["id"], id);
        assert_eq!(report["cannot_update"], Value::Null, "{id}");
        let gaps = json!([
            {"part": "next_kernel", "reason": "no_boot_menu"},
            {"part": "services", "reason": "no_systemd"},
            {"part": "updates", "reason": "no_package_lists"},
        ]);
        assert_eq!(report["gaps"], gaps, "{id}");
        assert_eq!(report["snaps"], json!([]), "{id}");
        assert!(packages(&report)?.contains_key("bash"), "{id}");
        let locked_to = if id == "amzn" {
            let version = [
                "rpm",
                "--query",
                "--queryformat=%{VERSION}",
                "system-release",
            ];
            json!(machine.say(&version)?)
        } else {
            Value::Null
        };
        assert_eq!(report["repository_version"], locked_to, "{id}");

        machine.copy_in(&repository, "/repo")?;
        shell(&machine, REPOSITORY)?;
        shell(&machine, PROGRAMS)?;
        if has_modules {
            shell(&machine, MODULE)?;
        }
        shell(&machine, LISTS)?;
        infra.database.change(OLDER).await?;
        let report = reported(&infra, &mut browser, &machine).await?;
        // The Agent only read, and it deleted the log of `dnf`.
        assert_eq!(shell(&machine, CHANGED)?, "", "{id}: files that changed");
        let (code, _) = machine.attempt("root", &["test", "-e", "/var/lib/infra-agent/dnf"])?;
        assert_eq!(code, Some(1), "{id}: the log of dnf");

        assert_eq!(report["next_kernel"], "5.14.0-611.el9.x86_64", "{id}");
        assert_eq!(machine.say(&["cat", "/grubby.calls"])?, "--default-kernel");
        let rows = report["packages"].as_array().ok_or("no packages")?;
        let installed = rpm_packages::installed(&shell(&machine, INSTALLED)?);
        assert_eq!(
            rpm_packages::reported(rows),
            installed,
            "{id}: the packages"
        );

        let named = packages(&report)?;
        for name in [
            "offered", "locked", "barred", "excluded", "moved", "ranked", "modular", "replaced",
            "lone",
        ] {
            assert_eq!(named.get(name), Some(&expected(name)), "{id}: {name}");
        }
        let twice = rows.iter().filter(|one| one["name"] == "twice");
        let mut twice: Vec<_> = twice
            .map(|one| [&one["version"], &one["offered_version"]])
            .collect();
        twice.sort_by_key(|[version, _]| version.to_string());
        let two = [["1.0-1", "2.0-1"], ["1.1-1", "2.0-1"]];
        assert_eq!(json!(twice), json!(two), "{id}: two versions");

        // Infra will assess each package of the vendor, and nobody holds one.
        for package in rows.iter().filter(|one| !is_of_the_test(one)) {
            assert_eq!(package["not_assessed"], Value::Null, "{id}: {package}");
            assert_eq!(package["is_held"], false, "{id}: {package}");
        }
        assert_eq!(
            named["infra-agent"]["not_assessed"], "unknown_source",
            "{id}"
        );
        if has_modules {
            let nginx = &named["nginx-filesystem"];
            assert_eq!(nginx["module_stream"], "nginx:1.24", "{id}");
            let version = nginx["version"].as_str().unwrap_or_default();
            assert!(version.starts_with("1:1.24."), "{id}: {version}");
        }
        let updates = rpm_packages::updates(&shell(&machine, UPDATES)?);
        assert_eq!(
            rpm_packages::reported_updates(rows),
            updates,
            "{id}: the offered updates"
        );

        let facts = infra.database.text(FACTS).await?;
        let expected = json!(["offered-source", "2.0-1", ["Example Ltd"]]);
        assert_eq!(source_of_the_update(&facts)?, expected, "{id}");
        for text in [MARK, "file:/", "http:", "https:", "gpg-pubkey"] {
            assert!(!facts.contains(text), "{id}: the report has {text}");
        }
        assert!(
            !machine.say(&["cat", "/agent.log"])?.contains(MARK),
            "{id}: the log"
        );

        // One repository without a list is enough, also on Amazon Linux, whose `dnf` leaves it out without a word.
        shell(&machine, LOST)?;
        // `grubby` says only this folder when the menu has no entry.
        shell(&machine, "echo /boot > /grubby.says")?;
        shell(&machine, "echo latest > /etc/dnf/vars/releasever")?;
        infra.database.change(OLDER).await?;
        let report = reported(&infra, &mut browser, &machine).await?;
        let gaps = json!([
            {"part": "next_kernel", "reason": "no_boot_menu"},
            {"part": "services", "reason": "no_systemd"},
            {"part": "updates", "reason": "no_package_lists"},
        ]);
        assert_eq!(report["gaps"], gaps, "{id}");
        assert_eq!(report["repository_version"], "latest", "{id}");
        let named = packages(&report)?;
        let held = ["locked", "barred", "excluded"].map(|name| named[name]["is_held"].clone());
        assert_eq!(
            json!(held),
            json!([true, false, false]),
            "{id}: only the lock is known"
        );

        shell(&machine, BROKEN)?;
        infra.database.change(OLDER).await?;
        let report = reported(&infra, &mut browser, &machine).await?;
        let gaps = json!([
            {"part": "next_kernel", "reason": "own_choice"},
            {"part": "services", "reason": "no_systemd"},
            {"part": "packages", "reason": "failed"},
            {"part": "updates", "reason": "failed"},
            {"part": "old_versions", "reason": "failed"},
        ]);
        assert_eq!(report["gaps"], gaps, "{id}: without rpm");
        infra
            .stop_without_a_secret_in_the_log(&[proof, MARK.to_owned()])
            .await?;
    }
    Ok(std::fs::remove_dir_all(repository)?)
}

#[tokio::test(flavor = "multi_thread")]
async fn container_a_system_that_infra_cannot_update_reports_its_packages() -> TestResult {
    for (test, image, mark, reason, not_assessed) in [
        (
            "report_fedora",
            FEDORA,
            "true",
            "unsupported_system",
            json!("unsupported_system"),
        ),
        (
            "report_amazon_2",
            AMAZON_LINUX_2,
            "true",
            "unsupported_system",
            json!("unsupported_system"),
        ),
        (
            "report_image",
            ROCKY_LINUX,
            "touch /run/ostree-booted && ln -s /usr/bin/false /usr/sbin/grubby",
            "image_based",
            Value::Null,
        ),
    ] {
        let (infra, mut browser, proof, machine) =
            joined_machine_with(test, image, "rpm", &INSTALL).await?;
        shell(&machine, NO_LISTS)?;
        shell(&machine, mark)?;
        let report = reported(&infra, &mut browser, &machine).await?;
        assert_eq!(report["cannot_update"], reason);
        assert_eq!(report["system"]["is_image_based"], reason == "image_based");
        let packages = packages(&report)?;
        assert_eq!(packages["bash"]["not_assessed"], not_assessed, "{test}");
        assert_eq!(report["repository_version"], Value::Null, "{test}");
        // Fedora has only version 5 of `dnf`, which this Agent does not know, and Amazon Linux 2 has none.
        let updates = if reason == "image_based" {
            "no_package_lists"
        } else {
            "unsupported_system"
        };
        let gap = json!({"part": "updates", "reason": updates});
        assert_eq!(report["gaps"][2], gap, "{test}");
        // `grubby` fails on the last one, and the others have none.
        let kernel = if reason == "image_based" {
            "failed"
        } else {
            "no_boot_menu"
        };
        let gap = json!({"part": "next_kernel", "reason": kernel});
        assert_eq!(report["gaps"][0], gap, "{test}");
        infra.stop_without_a_secret_in_the_log(&[proof]).await?;
    }
    Ok(())
}
