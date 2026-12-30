//! The versions that `dnf` offers, from the package lists that are already on this Machine. It never asks a repository.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;

use infra_protocol::Reason;
use tracing::warn;

use super::rpm::value_of;
use crate::program::{Error, read_from, read_with_code};

/// NOTE: `dnf` alone can be version 5, which has other options.
const DNF: &str = "/usr/bin/dnf-3";
/// NOTE: `dnf` always writes a log. This keeps it out of the one that people read.
const LOG_FOLDER: &str = "/var/lib/infra-agent/dnf";
/// NOTE: Amazon Linux leaves out each repository without a list, and then an update could be missing without a word.
const OPTIONS: [&str; 6] = [
    "--cacheonly",
    "--noplugins",
    "--quiet",
    "--setopt=logdir=/var/lib/infra-agent/dnf",
    "--setopt=logfilelevel=0",
    "--setopt=*.skip_if_unavailable=0",
];
const NEWEST: [&str; 5] = [
    "repoquery",
    "--available",
    "--latest-limit=1",
    "--qf",
    "%{name}\\t%{arch}\\t%{evr}\\t%{sourcerpm}\\t%{vendor}",
];
/// The vendor is the last column, because it is a free text.
const COLUMNS: usize = 5;
/// NOTE: `repoquery --upgrades` does not follow the priority of a repository, and an update does.
const UPDATES: &str = "check-update";
/// `dnf` ends with this code when there is an update.
const HAS_UPDATES: i32 = 100;
/// After the updates, `dnf` can name the packages that take the place of others.
const OBSOLETING: &str = "Obsoleting Packages";
/// `dnf` also says when an installed kernel does not run yet.
const NOTICE: &str = "Security: ";
const WITH_EXCLUDED: &str = "--disableexcludes=all";
/// For each architecture, for example documentation.
const EACH_ARCHITECTURE: &str = "noarch";

/// The answers of `dnf`. One that failed is `None`.
pub struct Said {
    /// The newest version of each package, also of an excluded one.
    newest: String,
    /// The same without the excluded versions.
    visible: Option<String>,
    updates: Option<String>,
}

/// A version of a package that a repository has.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Newest<'a> {
    pub version: &'a str,
    /// The file of its source package.
    pub source: Option<&'a str>,
    pub vendor: Option<&'a str>,
}

/// Something about a package, by its name and its architecture.
type ByPackage<'a, T> = BTreeMap<(&'a str, &'a str), T>;

pub struct Offers<'a> {
    newest: ByPackage<'a, Newest<'a>>,
    /// The visible versions and the updates. `None` when one of the two is not known.
    rest: Option<(ByPackage<'a, Newest<'a>>, ByPackage<'a, &'a str>)>,
}

pub async fn ask() -> Result<Said, Reason> {
    let said = ask_all().await;
    match fs::remove_dir_all(LOG_FOLDER) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            warn!(cause = %error.kind(), "the Agent cannot delete the log of dnf");
        }
        _ => {}
    }
    said
}

async fn ask_all() -> Result<Said, Reason> {
    let ask = async |more: &[&str]| read_from(DNF, &[&OPTIONS, &NEWEST[..], more].concat()).await;
    let newest = match ask(&[WITH_EXCLUDED]).await {
        // Without any repository, `dnf` does not fail.
        Ok(said) if !said.trim().is_empty() => said,
        Err(Error::Absent) => return Err(Reason::UnsupportedSystem),
        _ => return Err(Reason::NoPackageLists),
    };
    let visible = ask(&[]).await.ok();
    let updates = [&OPTIONS[..], &[UPDATES, WITH_EXCLUDED]].concat();
    Ok(Said {
        newest,
        visible: visible.filter(|said| !said.trim().is_empty()),
        updates: read_with_code(DNF, &updates, HAS_UPDATES).await.ok(),
    })
}

impl Said {
    #[cfg(test)]
    pub fn with(newest: &str, visible: Option<&str>, updates: Option<&str>) -> Self {
        Self {
            newest: newest.to_owned(),
            visible: visible.map(str::to_owned),
            updates: updates.map(str::to_owned),
        }
    }

    pub fn offers(&self) -> Offers<'_> {
        let rest = self.visible.as_ref().zip(self.updates.as_ref());
        Offers {
            newest: versions(&self.newest),
            rest: rest.map(|(visible, updates)| (versions(visible), versions_of_updates(updates))),
        }
    }
}

impl Offers<'_> {
    /// Whether the updates and the excluded versions are known.
    pub fn is_complete(&self) -> bool {
        self.rest.is_some()
    }

    /// The architecture and the newest version of a package, also when somebody excluded it.
    /// NOTE: the update says the architecture first, because a repository can still have the older version for the other one.
    pub fn newest<'b>(
        &'b self,
        name: &'b str,
        architecture: &'b str,
    ) -> Option<(&'b str, Newest<'b>)> {
        let update = self.found_update(name, architecture);
        let architecture = update.map_or(architecture, |(found, _)| found);
        find(&self.newest, name, architecture)
    }

    /// Whether an exclude hides the newest version.
    pub fn is_hidden(&self, name: &str, architecture: &str) -> bool {
        let Some((visible, _)) = &self.rest else {
            return false;
        };
        self.newest(name, architecture)
            .is_some_and(|(found, newest)| {
                let visible = visible.get(&(name, found));
                visible.is_none_or(|visible| visible.version != newest.version)
            })
    }

    pub fn update<'b>(&'b self, name: &'b str, architecture: &'b str) -> Option<&'b str> {
        let (_, version) = self.found_update(name, architecture)?;
        Some(version)
    }

    fn found_update<'b>(
        &'b self,
        name: &'b str,
        architecture: &'b str,
    ) -> Option<(&'b str, &'b str)> {
        let (_, updates) = self.rest.as_ref()?;
        find(updates, name, architecture)
    }
}

fn versions(said: &str) -> ByPackage<'_, Newest<'_>> {
    let version = |line| {
        let columns: Vec<&str> = str::splitn(line, COLUMNS, '\t').collect();
        let [name, architecture, version, source, vendor] = columns[..] else {
            return None;
        };
        let newest = Newest {
            version,
            source: value_of(source),
            vendor: value_of(vendor),
        };
        Some(((name, architecture), newest))
    };
    said.lines().filter_map(version).collect()
}

/// Three words for each update: `nginx.x86_64`, the version and the repository. A long word moves the next one to a new line.
fn versions_of_updates<'a>(said: &'a str) -> ByPackage<'a, &'a str> {
    let lines = said.lines().take_while(|line| *line != OBSOLETING);
    let lines = lines.filter(|line| !line.starts_with(NOTICE));
    let words: Vec<_> = lines.flat_map(str::split_whitespace).collect();
    let version = |update: &[&'a str]| match update {
        [package, version, _] => Some((package.rsplit_once('.')?, *version)),
        _ => None,
    };
    words.chunks(3).filter_map(version).collect()
}

/// The architecture and the version of an offered package. A newer version can be the first one that is for each
/// architecture, or the first one that is not.
fn find<'a, T: Copy>(
    versions: &ByPackage<'a, T>,
    name: &'a str,
    architecture: &'a str,
) -> Option<(&'a str, T)> {
    let get = |architecture| {
        let found = versions.get_key_value(&(name, architecture));
        found.map(|(&(_, architecture), &version)| (architecture, version))
    };
    get(architecture).or_else(|| {
        if architecture == EACH_ARCHITECTURE {
            get(std::env::consts::ARCH)
        } else {
            get(EACH_ARCHITECTURE)
        }
    })
}

#[cfg(test)]
mod tests;
