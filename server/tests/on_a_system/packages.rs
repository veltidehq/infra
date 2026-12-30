//! The packages of a report beside what the package system of the virtual machine says itself.

use std::collections::BTreeSet;

use serde_json::Value;

use super::Family;
use crate::TestResult;
use crate::rpm_packages::{
    INSTALLED, UPDATES, installed, reported, reported_updates, updates as updates_in,
};
use crate::running_infra::Infra;
use crate::virtual_machine::VirtualMachine;

/// The public repositories of RHEL, because a machine without a subscription has no other one.
const PUBLIC_REPOSITORIES: &str = r#". /etc/os-release; major="${VERSION_ID%%.*}"
for one in baseos appstream; do
    printf '[ubi-%s]\nname=%s\nbaseurl=https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi%s/%s/x86_64/%s/os\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release\ngpgcheck=1\nenabled=1\n' \
        "$one" "$one" "$major" "$major" "$one"
done > /etc/yum.repos.d/ubi.repo"#;
const VERSION_LOCK: &str = "dnf --quiet --assumeyes install python3-dnf-plugin-versionlock";
/// Version 8 and 9 of the RHEL family have modules.
const MODULE: &str = r#". /etc/os-release; case "$VERSION_ID" in 8* | 9*)
    dnf --quiet --assumeyes module enable nginx:1.24 && dnf --quiet --assumeyes install nginx-filesystem ;;
esac"#;
const MODULE_PACKAGE: &str = "nginx-filesystem";
const EXCLUDE: &str = "echo 'exclude=openssl-libs' >> /etc/dnf/dnf.conf";
const DEB_INSTALLED: &str = "dpkg-query --show --showformat='${db:Status-Status} ${Package} ${Version} ${Architecture}\\n' \
    | sed -n 's/^installed //p'";
const DEB_UPDATES: &str =
    "apt list --upgradable 2> /dev/null | sed -n 's,^\\([^/]*\\)/[^ ]* \\([^ ]*\\) .*,\\1 \\2,p'";

/// The package lists, and on the RHEL family a real module.
pub fn prepare(machine: &VirtualMachine, id: &str, family: Family) -> TestResult {
    if family == Family::Deb {
        machine.say("apt-get update")?;
        return Ok(());
    }
    if id == "rhel" {
        machine.say(PUBLIC_REPOSITORIES)?;
    }
    machine.say("dnf --quiet makecache")?;
    machine.say(VERSION_LOCK)?;
    machine.say(MODULE)?;
    Ok(())
}

/// Holds one package in each way that the system has, and gives their names.
pub fn hold(machine: &VirtualMachine, family: Family) -> TestResult<Vec<&'static str>> {
    if family == Family::Deb {
        machine.say("apt-mark hold bash")?;
        return Ok(vec!["bash"]);
    }
    machine.say("dnf --quiet versionlock add bash")?;
    machine.say(EXCLUDE)?;
    Ok(vec!["bash", "openssl-libs"])
}

/// The report has the same packages and offered updates as the system itself, and only `held` is held.
pub fn assert_same(
    machine: &VirtualMachine,
    family: Family,
    report: &Value,
    held: &[&str],
) -> TestResult {
    let packages = report["packages"].as_array().ok_or("no packages")?;
    let (all, updates) = match family {
        Family::Deb => (
            installed(&machine.say(DEB_INSTALLED)?),
            machine
                .say(DEB_UPDATES)?
                .lines()
                .map(str::to_owned)
                .collect(),
        ),
        Family::Rpm => (
            installed(&machine.say(INSTALLED)?),
            updates_in(&machine.say(UPDATES)?),
        ),
    };
    assert!(all.len() > 100, "{} packages", all.len());
    assert_eq!(reported(packages), all, "the packages");
    assert_eq!(reported_updates(packages), updates, "the updates");
    let is_held = packages.iter().filter(|one| one["is_held"] == true);
    let is_held: BTreeSet<_> = is_held.filter_map(|one| one["name"].as_str()).collect();
    assert_eq!(is_held, held.iter().copied().collect(), "the holds");
    let module = packages.iter().find(|one| one["name"] == MODULE_PACKAGE);
    let version = report["system"]["version"].as_str().unwrap_or_default();
    let has_modules = family == Family::Rpm && version.starts_with(['8', '9']);
    let stream = module.map(|one| &one["module_stream"]);
    let expected = Value::from("nginx:1.24");
    assert_eq!(stream, has_modules.then_some(&expected), "the module");
    Ok(())
}

/// Infra will assess each package of the image. Only the Agent itself has no vendor.
pub fn assert_vendor(report: &Value) -> TestResult {
    let packages = report["packages"].as_array().ok_or("no packages")?;
    for package in packages.iter().filter(|one| one["name"] != "infra-agent") {
        assert_eq!(package["not_assessed"], Value::Null, "{package}");
    }
    Ok(())
}

/// The packages without a source, and the updates without a source or without the vendor, in the saved report.
const WITHOUT_SOURCE: &str = "SELECT
    (SELECT count(*) FROM inventory.inventories, jsonb_array_elements(facts #> '{packages,value}') AS one
        WHERE one ->> 'name' <> 'infra-agent' AND '' IN (one ->> 'source', one ->> 'source_version'))
    + (SELECT count(*) FROM inventory.inventories, jsonb_array_elements(facts #> '{updates,value}') AS one
        WHERE '' IN (one ->> 'source', one ->> 'source_version') OR one -> 'origins' = '[]')";

/// Without them, Infra cannot match a package.
pub async fn assert_sources(infra: &Infra) -> TestResult {
    assert_eq!(infra.database.number(WITHOUT_SOURCE).await?, 0);
    Ok(())
}

/// The seconds since the publication of the newest list, or -1 when the Agent does not know it.
const AGE_OF_LISTS: &str = "SELECT coalesce(extract(epoch FROM now())::bigint
        - (facts ->> 'package_lists_published_at')::bigint, -1)
    FROM inventory.inventories";

/// The machine just got its lists, and each distribution publishes one more often than each 7 days. Only `apt` keeps this time.
pub async fn assert_age_of_lists(infra: &Infra, family: Family) -> TestResult {
    let age = infra.database.number(AGE_OF_LISTS).await?;
    let is_right = match family {
        Family::Deb => (0..7 * 24 * 3600).contains(&age),
        Family::Rpm => age == -1,
    };
    assert!(is_right, "{age} s");
    Ok(())
}

pub fn assert_repository_version(machine: &VirtualMachine, id: &str, report: &Value) -> TestResult {
    let expected = if id == "amzn" {
        let version = "rpm --query --queryformat '%{VERSION}' system-release";
        Value::from(machine.say(version)?)
    } else {
        Value::Null
    };
    assert_eq!(report["repository_version"], expected);
    Ok(())
}
