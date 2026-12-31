//! Another kernel from the repositories of the system: before the reboot the Machine needs one, and after it the first kernel is only
//! installed. No file of the system that says "reboot required" has a part in it.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::time::sleep;

use super::{Family, OLDER, Site};
use crate::TestResult;

/// Installs the newest other kernel of the same flavour that fits to the other packages. An older one becomes the first entry of GRUB.
/// NOTE: one of Debian Backports does not fit, because it needs other packages from there.
const INSTALL_DEB: &str = r#"set -e; export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
running="$(uname -r)"
case "$running" in *-cloud-amd64) flavour=cloud-amd64 ;; *) flavour="${running##*-}" ;; esac
for one in $(apt-cache search --names-only "^linux-image-[0-9].*-$flavour\$" | cut -d' ' -f1 | sed 's/^linux-image-//' \
    | grep --fixed-strings --line-regexp --invert-match "$running" | sort --version-sort --reverse); do
    if apt-get install --simulate --no-install-recommends "linux-image-$one" > /dev/null 2>&1; then other="$one"; break; fi
done
apt-get install --yes --no-install-recommends "linux-image-$other" >&2
if [ "$(printf '%s\n' "$running" "$other" | sort --version-sort | tail -n 1)" = "$running" ]; then
    echo "GRUB_TOP_LEVEL=/boot/vmlinuz-$other" >> /etc/default/grub
    update-grub >&2
fi
echo "$other""#;
/// The packages of the running kernel in another version. The tools, the headers and what the extra modules need have only one version
/// at a time.
const INSTALL_RPM: &str = r#"set -e
running="$(uname -r)"
name="$(rpm --query --file --queryformat='%{NAME}\n' "/lib/modules/$running/vmlinuz" | head -n 1)"
other="$(dnf --quiet repoquery "$name" --arch=x86_64 --queryformat='%{VERSION}-%{RELEASE}.%{ARCH}' | grep . \
    | grep --fixed-strings --line-regexp --invert-match "$running" | sort --version-sort | tail -n 1)"
parts="$(rpm --query --all --queryformat='%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' 'kernel*' \
    | grep --fixed-strings " $running" | cut -d' ' -f1 | grep --invert-match --extended-regexp 'tools|headers|libs|extra')"
dnf --quiet --assumeyes install $(for part in $parts; do echo "$part-$other"; done) >&2
grubby --set-default="/boot/vmlinuz-$other" >&2
echo "$other""#;
/// Alone, it says nothing about the kernel. Not each system makes it itself.
const SET_MARKER: &str = "touch /run/reboot-required";
const REMOVE_MARKER: &str = "rm --force /run/reboot-required /run/reboot-required.pkgs";
const VERSION_DEB: &str = "dpkg-query --show --showformat='${Version}' \"linux-image-$(uname -r)\"";
const SAID_VERSION: &str =
    "SELECT coalesce(facts ->> 'running_kernel_version', 'none') FROM inventory.inventories";
const OPEN_JOBS: &str = "SELECT count(*) FROM river.river_job WHERE state <> 'completed'";
const EVALUATION_LIMIT: Duration = Duration::from_secs(60);

impl Site {
    /// What the list of the Machines says about a restart, after the evaluation of the last report.
    async fn restart(&mut self) -> TestResult<Value> {
        let begin = Instant::now();
        while self.infra.database.number(OPEN_JOBS).await? > 0 {
            assert!(begin.elapsed() < EVALUATION_LIMIT, "no evaluation in time");
            sleep(Duration::from_millis(200)).await;
        }
        let answer = self.browser.get("/api/v1/machines").await?.json()?;
        let assessment = &answer["machines"][0]["assessment"];
        assert_ne!(assessment["state"], "waiting");
        Ok(assessment["restart"].clone())
    }

    fn assert_kernels(&self, report: &Value, [running, next]: [&str; 2], others: &Value) {
        assert_eq!(report["gaps"], json!([]));
        assert_eq!(report["running_kernel"], running);
        assert_eq!(report["next_kernel"], next);
        assert_eq!(&report["other_kernels"], others);
    }
}

/// Gives the kernel that runs at the end.
pub async fn needs_a_reboot(site: &mut Site) -> TestResult<String> {
    let first = site.machine.say("uname -r")?;
    site.machine.say(SET_MARKER)?;
    let report = site.report_now().await?;
    // An image can have more than one kernel.
    let before = report["other_kernels"].clone();
    site.assert_kernels(&report, [&first, &first], &before);
    let restart = site.restart().await?;
    assert_ne!(restart["is_old_kernel"], true, "{restart}");
    let version = match site.family {
        Family::Deb => site.machine.say(VERSION_DEB)?,
        Family::Rpm => "none".to_owned(),
    };
    assert_eq!(site.infra.database.text(SAID_VERSION).await?, version);

    let second = site.machine.say(match site.family {
        Family::Deb => INSTALL_DEB,
        Family::Rpm => INSTALL_RPM,
    })?;
    assert_ne!(first, second);
    // With the marker of the system, and without it.
    for step in [SET_MARKER, REMOVE_MARKER] {
        site.machine.say(step)?;
        let report = site.report_now().await?;
        let others = before.as_array().into_iter().flatten();
        let others: Vec<_> = others.filter(|one| **one != second).collect();
        site.assert_kernels(&report, [&first, &second], &json!(others));
        let restart = site.restart().await?;
        let needs = (&restart["needs"], &restart["is_old_kernel"]);
        assert_eq!(needs, (&json!("reboot"), &json!(true)), "{step}: {restart}");
    }

    // The Agent that runs now must not send the report that the one after the reboot has to send.
    site.machine.say("systemctl stop infra-agent")?;
    site.infra.database.change(OLDER).await?;
    site.machine.reboot()?;
    let report = site.next_report().await?;
    assert_eq!(site.machine.say("uname -r")?, second, "the kernel after it");
    let others = report["other_kernels"].clone();
    let is_there = others
        .as_array()
        .is_some_and(|all| all.contains(&json!(first)));
    assert!(is_there, "{others}");
    site.assert_kernels(&report, [&second, &second], &others);
    let restart = site.restart().await?;
    assert_ne!(restart["is_old_kernel"], true, "{restart}");
    site.assert_runs("another kernel")?;
    Ok(second)
}
