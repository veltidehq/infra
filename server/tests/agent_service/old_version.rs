//! A process that still uses the old version of a package after a real update with `dpkg`.
//! NOTE: Linux does not say in a normal container when a file was replaced, so the version is not known. The tests on virtual machines have it.

use serde_json::{Value, json};

use super::joined_machine_with;
use super::report::{FACTS, OLDER, reported, shell};
use crate::TestResult;
use crate::machine_container::UBUNTU;

/// Two versions of a package with one program, and a program that no package has. Both run, and then both files go away.
const UPDATE: &str = r#"set -e
build() {
    folder="/build/$1"
    mkdir -p "$folder/DEBIAN" "$folder/usr/lib/infra-test"
    cp /usr/bin/sleep "$folder/usr/lib/infra-test/used"
    printf 'Package: used-package\nVersion: %s\nArchitecture: all\nMaintainer: nobody <nobody@example.com>\nDescription: a test\n' \
        "$1" > "$folder/DEBIAN/control"
    dpkg-deb --build "$folder" "/build/$1.deb" > /dev/null
}
build 1.0
build 2.0
dpkg --install /build/1.0.deb > /dev/null
cp /usr/bin/sleep /tmp/no-package
/usr/lib/infra-test/used 1800 > /dev/null 2>&1 &
/tmp/no-package 1800 > /dev/null 2>&1 &
sleep 1
rm /tmp/no-package
dpkg --install /build/2.0.deb > /dev/null"#;
/// Only the search for the package of a file fails.
const BROKEN: &str = r#"set -e
mv /usr/bin/dpkg-query /usr/bin/dpkg-query.real
printf '#!/bin/sh\ntest "$1" != --search || exit 2\nexec /usr/bin/dpkg-query.real "$@"\n' > /usr/bin/dpkg-query
chmod 755 /usr/bin/dpkg-query"#;

fn gap(report: &Value) -> Option<&Value> {
    let gaps = report["gaps"].as_array()?;
    gaps.iter().find(|one| one["part"] == "old_versions")
}

#[tokio::test(flavor = "multi_thread")]
async fn container_an_agent_reports_the_process_that_uses_an_old_version() -> TestResult {
    let (infra, mut browser, _, machine) =
        joined_machine_with("old_version", UBUNTU, "deb", &["dpkg", "--install"]).await?;
    shell(&machine, UPDATE)?;
    let report = reported(&infra, &mut browser, &machine).await?;
    assert_eq!(gap(&report), None);
    let facts: Value = serde_json::from_str(&infra.database.text(FACTS).await?)?;
    let expected = json!([{"package": "used-package", "architecture": "all", "version": null, "process": "used",
        "service": null, "runs_virtual_machines": false, "is_first_process": false}]);
    assert_eq!(facts["old_versions"]["value"], expected);
    let restart = json!({"needs": "no_safe_restart", "services": [], "others": ["used"], "is_old_kernel": false});
    let expected = json!([{"package": "used-package", "architecture": "all", "version": null, "restart": restart}]);
    assert_eq!(report["old_versions"], expected);

    shell(&machine, BROKEN)?;
    infra.database.change(OLDER).await?;
    let report = reported(&infra, &mut browser, &machine).await?;
    let failed = json!({"part": "old_versions", "reason": "failed"});
    assert_eq!(gap(&report), Some(&failed));
    assert_eq!(report["old_versions"], Value::Null);
    assert!(report["packages"].is_array(), "the rest of the report");
    Ok(())
}
