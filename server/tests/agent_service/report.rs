//! The report of the real Agent on Ubuntu and Debian: real packages of the vendor, packages of a source of the test, and
//! planted secrets that no report may have.
//! NOTE: programs of the test stand for `systemctl` and `snap`. Only the virtual machines of Story 1.9 have the real ones.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use uuid::Uuid;

use super::joined_machine_with;
use super::process::Running;
use crate::TestResult;
use crate::machine_container::{DEBIAN, Machine, ROCKY_LINUX, UBUNTU};
use crate::running_infra::{Browser, Infra};

/// In each place that the Agent must not read.
const MARK: &str = "do-not-send-me";
const OLDER: &str = "UPDATE inventory.inventories SET reported_at = now() - interval '1 hour'";
const FACTS: &str = "SELECT facts::text FROM inventory.inventories";
const MACHINE: &str = "SELECT id FROM machines.machines";

/// A package source with the origin `Example Ltd`, and packages that come from nowhere.
const PACKAGES: &str = r#"set -e
other=i386; test "$(dpkg --print-architecture)" = amd64 || other=amd64
dpkg --add-architecture "$other"
build() { # name version architecture source
    folder="/build/$1-$2"
    mkdir -p "$folder/DEBIAN" "$folder/etc" /repo
    echo do-not-send-me > "$folder/etc/$1.conf"
    echo "/etc/$1.conf" > "$folder/DEBIAN/conffiles"
    printf 'Package: %s\nVersion: %s\nArchitecture: %s\nSource: %s\nMaintainer: nobody <nobody@example.com>\nDescription: do-not-send-me\n' \
        "$1" "$2" "$3" "$4" > "$folder/DEBIAN/control"
    dpkg-deb --build "$folder" "/repo/$1_$2.deb" > /dev/null
}
build offered 1.0 all offered-source
build offered 2.0 all offered-source
build replaced 1.0 all offered-source
build foreign 1.0 "$other" foreign
build removed 1.0 all removed
build lone 1.0 all lone
cd /repo
for file in offered_1.0.deb offered_2.0.deb; do
    dpkg-deb --field "$file"
    printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$file" "$(stat --format=%s "$file")" "$(sha256sum "$file" | cut -d ' ' -f 1)"
done > Packages
printf 'Origin: Example Ltd\nSuite: do-not-send-me\nSHA256:\n %s %s Packages\n' \
    "$(sha256sum Packages | cut -d ' ' -f 1)" "$(stat --format=%s Packages)" > Release
dpkg --install offered_1.0.deb replaced_1.0.deb foreign_1.0.deb removed_1.0.deb lone_1.0.deb > /dev/null
dpkg --remove removed > /dev/null
echo offered hold | dpkg --set-selections
"#;
/// NOTE: the lists of the vendor come from the network, as on a real Machine.
const LISTS: &str = "echo 'deb [trusted=yes] file:/repo ./' > /etc/apt/sources.list.d/example.list
    apt-get update";
/// A program with the name of one that runs virtual machines, a managed node, a boot menu, and more secrets.
const REST: &str = r#"set -e
cp /usr/bin/sleep /usr/local/bin/qemu-system-x86_64
SECRET=do-not-send-me qemu-system-x86_64 1800 0.1 > /dev/null 2>&1 &
sh -c 'sleep 1800; : do-not-send-me' > /dev/null 2>&1 &
mkdir -p /etc/eks /boot/grub /run/systemd/system
echo 'SECRET=do-not-send-me' >> /usr/lib/os-release
printf 'set default="0"\nmenuentry x {\n linux /vmlinuz-6.8.0-90-generic root=do-not-send-me\n}\n' > /boot/grub/grub.cfg
cat > /usr/bin/systemctl << 'END'
#!/bin/sh
echo "$*" >> /systemctl.calls
printf 'Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n\nId=old.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n\nId=gone.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n'
END
cat > /usr/bin/snap << 'END'
#!/bin/sh
echo "$*" >> /snap.calls
printf 'Name  Version  Rev  Tracking  Publisher  Notes\nlxd  5.21  1  latest  canonical  -\n'
END
chmod 755 /usr/bin/systemctl /usr/bin/snap
# The images switch the cache of `apt` off, and a real Machine does not.
rm -f /etc/apt/apt.conf.d/docker-clean /var/cache/apt/*.bin
touch /before
"#;
/// Three programs that fail, and a choice for the next start.
const BROKEN: &str =
    "for one in apt-cache snap systemctl; do ln -sf /usr/bin/false /usr/bin/$one; done
    printf 'next_entry=1\\n' > /boot/grub/grubenv";
/// A Machine that starts without GRUB.
const LINKED: &str = "rm -r /boot/grub && ln -s vmlinuz-6.8.0-91-generic /boot/vmlinuz";
/// Each file that changed since `/before`, without the ones of the test and the log.
const CHANGED: &str = "find / -xdev -type f -newer /before ! -path '/agent.*' ! -path '/*.calls' \
    ! -path '/proc/*' ! -path '/sys/*' ! -path '/dev/*'";

fn shell(machine: &Machine, script: &str) -> TestResult<String> {
    machine.say(&["sh", "-c", script])
}

/// Starts the Agent, waits until the Server has its report, and gives what the page of the Machine gets.
async fn reported(infra: &Infra, browser: &mut Browser, machine: &Machine) -> TestResult<Value> {
    let (_, port) = infra.agent_port.rsplit_once(':').ok_or("no port")?;
    let agent = Running::start(machine)?;
    agent.wait_for_held_request(port.parse()?)?;
    agent.stop()?;
    let id: Uuid = sqlx::query_scalar(MACHINE)
        .fetch_one(&infra.database.pool)
        .await?;
    let path = format!("/api/v1/machines/{id}/inventory");
    let answer = browser.get(&path).await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    let report = answer.json()?["report"].clone();
    assert!(report.is_object(), "no report");
    Ok(report)
}

fn packages(report: &Value) -> TestResult<BTreeMap<String, Value>> {
    let packages = report["packages"].as_array().ok_or("no packages")?;
    let named = packages.iter().filter_map(|one| {
        let name = one["name"].as_str()?.to_owned();
        Some((name, one.clone()))
    });
    Ok(named.collect())
}

/// With more than one thread, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_an_agent_reports_what_its_machine_has() -> TestResult {
    for (test, image, id, vendor) in [
        ("report_ubuntu", UBUNTU, "ubuntu", "Ubuntu"),
        ("report_debian", DEBIAN, "debian", "Debian"),
    ] {
        let (infra, mut browser, proof, machine) =
            joined_machine_with(test, image, "deb", &["dpkg", "--install"]).await?;
        // Before the first `apt-get update`, as in a new image, and without systemd, snaps and a boot menu.
        shell(&machine, "rm -rf /var/lib/apt/lists/*")?;
        let report = reported(&infra, &mut browser, &machine).await?;
        assert_eq!(report["system"]["id"], id);
        let gaps = json!([
            {"part": "next_kernel", "reason": "no_boot_menu"},
            {"part": "services", "reason": "no_systemd"},
            {"part": "updates", "reason": "no_package_lists"},
        ]);
        assert_eq!(report["gaps"], gaps, "{id}");
        assert_eq!(report["snaps"], json!([]), "{id}");
        assert_eq!(report["virtual_machines"], 0, "{id}");
        assert_eq!(report["managed_node"], Value::Null, "{id}");
        assert!(packages(&report)?.contains_key("bash"), "{id}");

        shell(&machine, PACKAGES)?;
        shell(&machine, LISTS)?;
        shell(&machine, REST)?;
        infra.database.change(OLDER).await?;
        let report = reported(&infra, &mut browser, &machine).await?;
        let running = machine.say(&["uname", "-r"])?;
        let boot = machine.say(&["cat", "/proc/sys/kernel/random/boot_id"])?;
        assert_eq!(report["running_kernel"], json!(running), "{id}");
        assert_eq!(report["boot_id"], json!(boot), "{id}");
        assert_eq!(report["next_kernel"], "6.8.0-90-generic", "{id}");
        assert_eq!(report["virtual_machines"], 1, "{id}");
        assert_eq!(report["managed_node"], "eks", "{id}");
        assert_eq!(report["gaps"], json!([]), "{id}");
        let services = json!([
            {"name": "ssh.service", "state": "active", "sub_state": "running"},
            {"name": "old.service", "state": "inactive", "sub_state": "dead"},
        ]);
        assert_eq!(report["services"], services, "{id}");
        let snaps = json!([{"name": "lxd", "version": "5.21"}]);
        assert_eq!(report["snaps"], snaps, "{id}");

        let mut found = packages(&report)?;
        let own = machine.say(&["dpkg", "--print-architecture"])?;
        let other = if own == "amd64" { "i386" } else { "amd64" };
        let package = |architecture: &str, source: &str, origins: Value| {
            json!({
                "version": "1.0", "architecture": architecture, "source": source, "origins": origins,
                "is_held": false, "offered_version": null, "not_assessed": "unknown_source",
            })
        };
        let mut offered = package("all", "offered-source", json!(["Example Ltd"]));
        offered["is_held"] = json!(true);
        offered["offered_version"] = json!("2.0");
        offered["not_assessed"] = json!("other_source");
        // Nobody offers this one, and the other package of its source has a version from the source of the test.
        let mut replaced = package("all", "offered-source", json!([]));
        replaced["not_assessed"] = json!("other_source");
        for (name, mut expected) in [
            ("offered", offered),
            ("replaced", replaced),
            ("foreign", package(other, "foreign", json!([]))),
            ("lone", package("all", "lone", json!([]))),
        ] {
            expected["name"] = json!(name);
            assert_eq!(found.remove(name), Some(expected), "{id}: {name}");
        }
        assert!(!found.contains_key("removed"), "{id}: only its settings");
        let agent = found.remove("infra-agent").ok_or("no Agent")?;
        assert_eq!(agent["not_assessed"], "unknown_source", "{id}");
        let bash = found.get("bash").ok_or("no bash")?;
        let version = machine.say(&["dpkg-query", "--show", "--showformat=${Version}", "bash"])?;
        assert_eq!(
            (&bash["version"], &bash["source"]),
            (&json!(version), &json!("bash"))
        );
        // Infra will assess each package of the vendor, also one that a newer version replaced since the image.
        for (name, package) in &found {
            assert_eq!(
                package["not_assessed"],
                Value::Null,
                "{id}: {name}: {package}"
            );
        }
        let of_vendor = |one: &&Value| one["origins"] == json!([vendor]);
        assert!(found.values().filter(of_vendor).count() > 20, "{id}");
        // The Agent only read: no cache of `apt`, no other file.
        assert_eq!(shell(&machine, CHANGED)?, "", "{id}: files that changed");
        // What `apt` itself says, without the package of the test.
        let upgrades = "apt list --upgradable | sed -n 's,/.*,,p' | grep -v -x offered | sort";
        let upgrades = shell(&machine, upgrades)?;
        let updates = found.iter();
        let updates = updates.filter(|(_, package)| package["offered_version"].is_string());
        let updates: Vec<_> = updates.map(|(name, _)| name.as_str()).collect();
        let upgrades: Vec<_> = upgrades.lines().collect();
        assert_eq!(updates, upgrades, "{id}: the offered updates");

        let facts = infra.database.text(FACTS).await?;
        for secret in [MARK, "file:/repo", "http", "1800", "Example <"] {
            assert!(!facts.contains(secret), "{id}: the report has {secret}");
        }
        let said = machine.say(&["cat", "/agent.log"])?;
        assert!(!said.contains(MARK), "{id}: the log");
        let services = "show --all --property=Id,LoadState,ActiveState,SubState *.service";
        assert_eq!(machine.say(&["cat", "/systemctl.calls"])?, services);
        let list = "list --unicode=never --color=never";
        assert_eq!(machine.say(&["cat", "/snap.calls"])?, list);

        // A part that fails does not stop the others.
        shell(&machine, BROKEN)?;
        infra.database.change(OLDER).await?;
        let report = reported(&infra, &mut browser, &machine).await?;
        let gaps = json!([
            {"part": "next_kernel", "reason": "own_choice"},
            {"part": "services", "reason": "failed"},
            {"part": "updates", "reason": "failed"},
            {"part": "snaps", "reason": "failed"},
        ]);
        assert_eq!(report["gaps"], gaps, "{id}");
        assert!(packages(&report)?.contains_key("bash"), "{id}");
        assert_eq!(report["running_kernel"], json!(running), "{id}");
        shell(&machine, LINKED)?;
        infra.database.change(OLDER).await?;
        let report = reported(&infra, &mut browser, &machine).await?;
        assert_eq!(report["next_kernel"], "6.8.0-91-generic", "{id}");
        infra
            .stop_without_a_secret_in_the_log(&[proof, MARK.to_owned()])
            .await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn container_a_machine_without_dpkg_reports_the_other_facts() -> TestResult {
    let install = ["rpm", "--install"];
    let (infra, mut browser, proof, machine) =
        joined_machine_with("report_rocky", ROCKY_LINUX, "rpm", &install).await?;
    let report = reported(&infra, &mut browser, &machine).await?;
    assert_eq!(report["system"]["id"], "rocky");
    let running = machine.say(&["uname", "-r"])?;
    assert_eq!(report["running_kernel"], json!(running));
    let gaps = json!([
        {"part": "next_kernel", "reason": "no_boot_menu"},
        {"part": "services", "reason": "no_systemd"},
        {"part": "packages", "reason": "unsupported_system"},
        {"part": "updates", "reason": "unsupported_system"},
    ]);
    assert_eq!(report["gaps"], gaps);
    assert_eq!(report["packages"], Value::Null);
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}
