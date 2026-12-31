//! A package that somebody removes while a service still runs its program. No package has the file then, and only the log of the package
//! system knows which one had it.

use serde_json::{Value, json};

use super::{Family, Site};
use crate::TestResult;

const INSTALL_DEB: &str = "DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 \
    apt-get install --yes --no-install-recommends socat >&2";
const INSTALL_RPM: &str = "dnf --quiet --assumeyes install socat >&2";
const VERSION_DEB: &str = "dpkg-query --show --showformat='${Version}' socat";
/// As the report has it: without an epoch 0.
const VERSION_RPM: &str =
    "rpm --query --queryformat='%{EPOCHNUM}:%{VERSION}-%{RELEASE}' socat | sed 's/^0://'";
const START: &str = r#"set -e
program="$(command -v socat)"
printf '[Service]\nExecStart=%s TCP-LISTEN:4447,fork /dev/null\n' "$program" > /run/systemd/system/infra-removed.service
systemctl daemon-reload
systemctl start infra-removed
for _ in $(seq 60); do
    if ss --listening --tcp --numeric | grep -q ':4447 '; then exit 0; fi
    sleep 1
done
echo "nobody listens" >&2
exit 1"#;
const REMOVE_DEB: &str =
    "DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get remove --yes socat >&2";
const REMOVE_RPM: &str = "dnf --quiet --assumeyes remove socat >&2";
/// The service runs on, and Linux says that its program is not there any more.
const USED: &str =
    "readlink \"/proc/$(systemctl show --property=MainPID --value infra-removed)/exe\"";
const STOP: &str = "systemctl stop infra-removed
rm /run/systemd/system/infra-removed.service && systemctl daemon-reload";

/// Whether each replaced file of this system has its package.
const KNOWS_ALL: &str = "SELECT facts ->> 'are_removed_packages_known' FROM inventory.inventories";

fn of_socat(report: &Value) -> Vec<&Value> {
    let all = report["old_versions"].as_array().into_iter().flatten();
    all.filter(|one| one["package"] == "socat").collect()
}

pub async fn is_reported(site: &mut Site) -> TestResult {
    let (architecture, install, version, remove) = match site.family {
        Family::Deb => ("amd64", INSTALL_DEB, VERSION_DEB, REMOVE_DEB),
        Family::Rpm => ("x86_64", INSTALL_RPM, VERSION_RPM, REMOVE_RPM),
    };
    site.machine.say(install)?;
    let version = site.machine.say(version)?;
    site.machine.say(START)?;
    let report = site.report_now().await?;
    assert!(of_socat(&report).is_empty(), "it is still installed");
    site.machine.say(remove)?;
    let used = site.machine.say(USED)?;
    assert!(used.ends_with(" (deleted)"), "{used}");

    let report = site.report_now().await?;
    assert_eq!(report["gaps"], json!([]));
    let restart = json!({"needs": "service_restart", "services": ["infra-removed"], "others": [], "is_old_kernel": false});
    let expected = json!({"package": "socat", "architecture": architecture, "version": version, "restart": restart});
    assert_eq!(of_socat(&report), [&expected]);
    let packages = report["packages"].as_array().ok_or("no packages")?;
    assert!(packages.iter().all(|one| one["name"] != "socat"));

    site.machine.say(STOP)?;
    let report = site.report_now().await?;
    assert!(of_socat(&report).is_empty(), "nothing uses it any more");
    assert_eq!(site.infra.database.text(KNOWS_ALL).await?, "true");
    site.assert_runs("removed package")
}
