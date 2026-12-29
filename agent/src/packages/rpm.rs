//! The packages of `rpm`, with the updates and the holds that `dnf` knows.

use std::collections::BTreeSet;
use std::fs;

use infra_protocol::{Fact, Package, Reason, Update, clean};

use super::Known;
use super::dnf::{self, Offers};
use super::version_lock::{Names, VersionLock};
use crate::program::read_from;

const RPM: &str = "/usr/bin/rpm";
/// NOTE: the vendor is the last column, because it is a free text.
const QUERY: [&str; 3] = [
    "--query",
    "--all",
    "--queryformat=%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t%{MODULARITYLABEL}\\t%{VENDOR}\\n",
];
/// The `rpm` of version 7 of the RHEL family and of Amazon Linux 2 knows no modules, and then it says nothing at all.
const QUERY_WITHOUT_MODULES: [&str; 3] = [
    "--query",
    "--all",
    "--queryformat=%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t(none)\\t%{VENDOR}\\n",
];
const COLUMNS: usize = 8;
const NO_VALUE: &str = "(none)";
/// `rpm` keeps each key that signs packages as a package with this name.
const SIGNING_KEY: &str = "gpg-pubkey";
/// Its first line takes the place of the version that the system itself has.
const CHOSEN_REPOSITORY_VERSION: &str = "/etc/dnf/vars/releasever";
/// On Amazon Linux, the version of this package is the one of the repositories.
const SYSTEM_RELEASE: &str = "system-release";

/// One line of `rpm`.
struct Installed<'a> {
    name: &'a str,
    /// With the epoch when it is not 0, as `dnf` prints it.
    version: String,
    architecture: &'a str,
    source: &'a str,
    module_stream: Option<String>,
    vendor: Option<&'a str>,
}

pub async fn installed() -> Result<Known, Reason> {
    let mut said = read_from(RPM, &QUERY).await?;
    if said.is_empty() {
        said = read_from(RPM, &QUERY_WITHOUT_MODULES).await?;
    }
    let installed = read_installed(&said);
    // Ubuntu and Debian have the program `rpm` too, but not its packages.
    if installed.is_empty() {
        return Err(Reason::UnsupportedSystem);
    }
    let lock = VersionLock::read();
    let said = dnf::ask().await;
    let offers = said.as_ref().map(dnf::Said::offers);
    let chosen = fs::read_to_string(CHOSEN_REPOSITORY_VERSION).unwrap_or_default();
    // Only `dnf` uses this version. Amazon Linux 2 has the package too, and there it says nothing about the repositories.
    let has_dnf = !matches!(said, Err(Reason::UnsupportedSystem));
    let newest = offers.as_ref().ok();
    Ok(Known {
        packages: Fact::of_list(packages(&installed, newest, &lock)),
        updates: match &offers {
            Err(reason) => Fact::Unknown(**reason),
            Ok(offers) => updates(&installed, offers),
        },
        repository_version: has_dnf
            .then(|| repository_version(&chosen, &installed))
            .flatten(),
    })
}

fn read_installed(said: &str) -> Vec<Installed<'_>> {
    let installed = |line| {
        let columns: Vec<&str> = str::splitn(line, COLUMNS, '\t').collect();
        let [
            name,
            epoch,
            version,
            release,
            architecture,
            source,
            module,
            vendor,
        ] = columns[..]
        else {
            return None;
        };
        let version = format!("{version}-{release}");
        (name != SIGNING_KEY).then(|| Installed {
            name,
            source: value_of(source).map(source_name).unwrap_or_default(),
            version: match epoch {
                "0" => version,
                epoch => format!("{epoch}:{version}"),
            },
            architecture: value_of(architecture).unwrap_or_default(),
            module_stream: value_of(module).and_then(module_stream),
            vendor: value_of(vendor),
        })
    };
    said.lines().filter_map(installed).collect()
}

fn value_of(text: &str) -> Option<&str> {
    (text != NO_VALUE && !text.is_empty()).then_some(text)
}

/// `nginx` of `nginx-1.24.0-5.el9.src.rpm`.
fn source_name(file: &str) -> &str {
    let mut parts = file.rsplitn(3, '-');
    parts.nth(2).unwrap_or(file)
}

/// `nginx:1.24` of `nginx:1.24:9040020240905101129:9`.
fn module_stream(label: &str) -> Option<String> {
    let mut parts = label.split(':');
    Some(format!("{}:{}", parts.next()?, parts.next()?))
}

fn packages(installed: &[Installed], offers: Option<&Offers>, lock: &VersionLock) -> Vec<Package> {
    let package = |one: &Installed| {
        let newest = offers.and_then(|offers| offers.newest(one.name, one.architecture));
        let is_excluded = offers.is_some_and(|all| all.is_hidden(one.name, one.architecture));
        let names = Names::of(one.name, one.architecture, &one.version);
        let newest =
            newest.map(|(architecture, version)| Names::of(one.name, architecture, version));
        Package {
            name: clean(one.name),
            version: clean(&one.version),
            architecture: clean(one.architecture),
            source: clean(one.source),
            module_stream: one.module_stream.as_deref().map(clean),
            origins: one.vendor.map(clean).into_iter().collect(),
            other_origins: Vec::new(),
            is_held: is_excluded || lock.holds(&names, newest.as_ref()),
        }
    };
    installed.iter().map(package).collect()
}

/// One for each name and architecture, because several versions of a package can be installed.
fn updates(installed: &[Installed], offers: &Offers) -> Fact<Vec<Update>> {
    let names: BTreeSet<_> = installed
        .iter()
        .map(|one| (one.name, one.architecture))
        .collect();
    let update = |(name, architecture)| {
        let version = offers.update(name, architecture)?;
        Some(Update {
            name: clean(name),
            architecture: clean(architecture),
            version: clean(version),
        })
    };
    if offers.is_complete() {
        Fact::of_list(names.into_iter().filter_map(update).collect())
    } else {
        Fact::Unknown(Reason::Failed)
    }
}

fn repository_version(chosen: &str, installed: &[Installed]) -> Option<String> {
    let chosen = chosen.lines().next().unwrap_or_default().trim();
    if !chosen.is_empty() {
        return Some(clean(chosen));
    }
    let release = installed.iter().find(|one| one.name == SYSTEM_RELEASE)?;
    let (version, _) = release.version.rsplit_once('-')?;
    Some(clean(version))
}

#[cfg(test)]
mod tests;
