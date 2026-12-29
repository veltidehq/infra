//! What `rpm` and `dnf` themselves say about the packages of a Machine, for the comparison with the report of its Agent.

use std::collections::BTreeSet;

use serde_json::Value;

/// All installed packages without the keys that sign packages.
pub const INSTALLED: &str =
    "rpm --query --all --queryformat '%{NAME} %{EVR} %{ARCH}\\n' | grep -v '^gpg-pubkey '";
/// It ends with 100 when there is an update. A hold hides none here.
pub const UPDATES: &str = "dnf-3 --quiet --cacheonly --disableplugin=versionlock --disableexcludes=all check-update \
    2> /dev/null || test $? = 100";

/// The lines of `INSTALLED`, as the report has them.
pub fn installed(said: &str) -> BTreeSet<String> {
    // The report leaves out an epoch of 0, also one that the package itself says.
    said.lines().map(|line| line.replace(" 0:", " ")).collect()
}

/// The same lines from a report.
pub fn reported(packages: &[Value]) -> BTreeSet<String> {
    let line = |one: &Value| {
        let text = |field: &str| one[field].as_str().unwrap_or_default().to_owned();
        [text("name"), text("version"), text("architecture")].join(" ")
    };
    packages.iter().map(line).collect()
}

/// The name and the version of each update in the answer of `UPDATES`: three words for each one, and then the packages that
/// take the place of others.
pub fn updates(said: &str) -> BTreeSet<String> {
    let said = said.split("Obsoleting Packages").next().unwrap_or_default();
    let words: Vec<_> = said.split_whitespace().collect();
    let (updates, _) = words.as_chunks();
    let update = |[package, version, _]: &[&str; 3]| {
        let (name, _) = package.rsplit_once('.')?;
        Some(format!("{name} {version}"))
    };
    updates.iter().filter_map(update).collect()
}

/// The same from a report.
pub fn reported_updates(packages: &[Value]) -> BTreeSet<String> {
    let update = |one: &Value| {
        let (name, version) = (one["name"].as_str()?, one["offered_version"].as_str()?);
        Some(format!("{name} {version}"))
    };
    packages.iter().filter_map(update).collect()
}
