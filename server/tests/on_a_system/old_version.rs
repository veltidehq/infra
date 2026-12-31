//! A library that gets an update while processes use it: a service, a process without one, a service with a virtual machine, and a
//! process with an image as its root.

use serde_json::{Value, json};

use super::{Family, Site};
use crate::TestResult;

/// Installs the oldest version that a repository has as a package, so that an update is there. Without `needrestart`, which would restart
/// the services of this test on Ubuntu.
const OLDER_DEB: &str = "set -e; export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
old=\"$(apt-cache madison libssl3t64 | grep 'Packages$' | cut -d'|' -f2 | tr -d ' ' | sort --version-sort | head -n 1)\"
apt-get install --yes --allow-downgrades --no-install-recommends \"libssl3t64=$old\" \"openssl=$old\" >&2";
/// The one before the newest version. The first ones of version 8 do not fit to the other packages any more.
const OLDER_RPM: &str = "set -e
query() { dnf --quiet repoquery \"$@\" --arch=x86_64 --queryformat='%{EPOCH}:%{VERSION}-%{RELEASE}' openssl-libs | grep .; }
new=\"$(query --latest-limit=1)\"
old=\"$(query --latest-limit=2 | grep --fixed-strings --line-regexp --invert-match \"$new\" | head -n 1)\"
dnf --quiet --assumeyes --allowerasing install \"openssl-libs-$old\" \"openssl-$old\" >&2";
const UPDATE_DEB: &str = "DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 \
    apt-get install --yes --no-install-recommends libssl3t64 openssl >&2";
const UPDATE_RPM: &str = "dnf --quiet --assumeyes --allowerasing upgrade openssl-libs openssl >&2";
const VERSION_DEB: &str = "dpkg-query --show --showformat='${Version}' libssl3t64";
/// As the report has it: without an epoch 0.
const VERSION_RPM: &str =
    "rpm --query --queryformat='%{EPOCHNUM}:%{VERSION}-%{RELEASE}' openssl-libs | sed 's/^0://'";

/// The root of the last service is an image with files of its own. NOTE: as in a container, its paths look like the ones of the Machine.
const START: &str = r#"set -e
unit() { printf '[Service]\nExecStart=%s\n' "$2" > "/run/systemd/system/$1.service"; }
cp /usr/bin/openssl /usr/local/bin/qemu-kvm
cat > /usr/local/bin/infra-image <<'END'
#!/bin/sh
set -e
mkdir -p /run/infra-image
mount -t tmpfs tmpfs /run/infra-image
mkdir /run/infra-image/upper /run/infra-image/work /run/infra-image/root
mount -t overlay overlay -o lowerdir=/,upperdir=/run/infra-image/upper,workdir=/run/infra-image/work /run/infra-image/root
cd /run/infra-image/root
mkdir -p old proc
pivot_root . old
exec chroot . /bin/sh -c 'mount -t proc proc /proc && umount --lazy /old && exec /usr/bin/openssl s_server -nocert -accept 4444'
END
cat > /usr/local/bin/infra-mount <<'END'
#!/bin/sh
set -e
mkdir -p /run/infra-mount
mount -t tmpfs tmpfs /run/infra-mount
mkdir /run/infra-mount/upper /run/infra-mount/work
mount -t overlay overlay -o lowerdir=/usr,upperdir=/run/infra-mount/upper,workdir=/run/infra-mount/work /usr
exec /usr/bin/openssl s_server -nocert -accept 4445
END
cat > /usr/local/bin/infra-machine <<'END'
#!/bin/sh
/usr/bin/openssl s_server -nocert -accept 4446 &
exec /usr/local/bin/qemu-kvm s_server -nocert -accept 4443
END
chmod 755 /usr/local/bin/infra-*
unit infra-old '/usr/bin/openssl s_server -nocert -accept 4441'
unit infra-machine /usr/local/bin/infra-machine
unit infra-image '/usr/bin/unshare --mount /usr/local/bin/infra-image'
unit infra-mount '/usr/bin/unshare --mount /usr/local/bin/infra-mount'
systemctl daemon-reload
systemctl start infra-old infra-machine infra-image infra-mount
nohup systemd-run --scope --unit=infra-alone /usr/bin/openssl s_server -nocert -accept 4442 < /dev/null > /dev/null 2>&1 &
for port in 4441 4442 4443 4444 4445 4446; do
    for _ in $(seq 60); do
        if ss --listening --tcp --numeric | grep -q ":$port "; then continue 2; fi
        sleep 1
    done
    echo "nobody listens on $port" >&2
    exit 1
done"#;
/// An update of the image, and of the folder over `/usr`: another file gets the name of the library of the process.
const REPLACE_IN_IMAGE: &str = r#"set -e
for unit in infra-image infra-mount; do
    process="/proc/$(systemctl show --property=MainPID --value $unit)"
    file="$(sed -n 's,^.* r-xp .* \(/[^ ]*/libssl\.so\.[^ ]*\)$,\1,p' "$process/maps" | head -n 1)"
    root="$process/root"
    cp "$root$file" "$root$file.new"
    mv "$root$file.new" "$root$file"
done"#;
/// The names of the units whose main process uses a deleted `libssl`, as Linux says it.
const USERS: &str = r#"for unit in infra-old infra-machine infra-image infra-mount; do
    if grep -q 'r-xp.*/libssl\.so\..*(deleted)$' "/proc/$(systemctl show --property=MainPID --value $unit)/maps"; then echo $unit; fi
done"#;
const STOP: &str = "systemctl stop infra-old infra-machine infra-image infra-mount infra-alone.scope
rm /run/systemd/system/infra-*.service /usr/local/bin/qemu-kvm /usr/local/bin/infra-* && systemctl daemon-reload";
/// The uses of the test in the saved report, with the name of each process.
const USES: &str =
    "SELECT coalesce(jsonb_agg(one ORDER BY one ->> 'service', one ->> 'process'), '[]')::text
    FROM inventory.inventories, jsonb_array_elements(facts #> '{old_versions,value}') AS one
    WHERE one ->> 'package' IN ('libssl3t64', 'openssl-libs')
        AND (one ->> 'service' LIKE 'infra-%' OR one ->> 'process' IN ('openssl', 'qemu-kvm'))";

/// Each old version of the library with its restart, as the page of the Machine has it.
fn of_library<'a>(report: &'a Value, library: &str) -> Vec<&'a Value> {
    let all = report["old_versions"].as_array().into_iter().flatten();
    all.filter(|one| one["package"] == library).collect()
}

pub async fn is_reported(site: &mut Site) -> TestResult {
    let (library, architecture, older, update, version) = match site.family {
        Family::Deb => ("libssl3t64", "amd64", OLDER_DEB, UPDATE_DEB, VERSION_DEB),
        Family::Rpm => ("openssl-libs", "x86_64", OLDER_RPM, UPDATE_RPM, VERSION_RPM),
    };
    site.machine.say(older)?;
    let old = site.machine.say(version)?;
    site.machine.say(START)?;
    site.machine.say(update)?;
    let new = site.machine.say(version)?;
    assert_ne!(old, new, "no repository has another version");
    site.machine.say(REPLACE_IN_IMAGE)?;
    let users = "infra-old\ninfra-machine\ninfra-image\ninfra-mount";
    assert_eq!(site.machine.say(USERS)?, users, "what Linux says");

    let report = site.report_now().await?;
    assert_eq!(report["gaps"], json!([]));
    let one_use = |process: &str, service: Option<&str>, runs_virtual_machines: bool| {
        json!({"package": library, "architecture": architecture, "version": old, "process": process, "service": service,
            "runs_virtual_machines": runs_virtual_machines, "is_first_process": false})
    };
    let uses: Value = serde_json::from_str(&site.infra.database.text(USES).await?)?;
    let expected = json!([
        // Both processes of the service with the virtual machine.
        one_use("openssl", Some("infra-machine.service"), true),
        one_use("qemu-kvm", Some("infra-machine.service"), true),
        one_use("openssl", Some("infra-old.service"), false),
        // The one with an image as its root is not there, and also not the one with another folder over `/usr`.
        one_use("openssl", None, false),
    ]);
    assert_eq!(uses, expected);
    let of_old = of_library(&report, library);
    let of_old = of_old.iter().find(|one| one["version"] == old);
    let restart = &of_old.ok_or("no old version")?["restart"];
    assert_eq!(restart["needs"], "no_safe_restart", "{restart}");
    let has = |list: &str, name: &str| {
        let names = restart[list].as_array();
        names.is_some_and(|names| names.contains(&json!(name)))
    };
    assert!(has("services", "infra-old"), "{restart}");
    assert!(
        has("others", "openssl") && has("others", "infra-machine"),
        "{restart}"
    );
    // Each entry has a version, because the log of the package system has each update.
    for one in of_library(&report, library) {
        assert_ne!(one["version"], Value::Null, "{one}");
    }

    site.machine.say("systemctl restart infra-old")?;
    let report = site.report_now().await?;
    let users: Vec<_> = of_library(&report, library)
        .iter()
        .flat_map(|one| one["restart"]["services"].as_array().cloned())
        .flatten()
        .collect();
    assert!(!users.contains(&json!("infra-old")), "{users:?}");
    site.machine.say(STOP)?;
    site.assert_runs("old versions")
}
