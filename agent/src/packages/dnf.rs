//! The versions that `dnf` offers, from the package lists that are already on this Machine. It never asks a repository.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;

use infra_protocol::Reason;
use tracing::warn;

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
    "%{name}\\t%{arch}\\t%{evr}",
];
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

/// Versions by the name and the architecture of their package.
type Versions<'a> = BTreeMap<(&'a str, &'a str), &'a str>;

pub struct Offers<'a> {
    newest: Versions<'a>,
    /// The visible versions and the updates. `None` when one of the two is not known.
    rest: Option<[Versions<'a>; 2]>,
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
            rest: rest.map(|(visible, updates)| [versions(visible), versions_of_updates(updates)]),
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
    ) -> Option<(&'b str, &'b str)> {
        let update = self.found_update(name, architecture);
        let architecture = update.map_or(architecture, |(found, _)| found);
        find(&self.newest, name, architecture)
    }

    /// Whether an exclude hides the newest version.
    pub fn is_hidden(&self, name: &str, architecture: &str) -> bool {
        let Some([visible, _]) = &self.rest else {
            return false;
        };
        self.newest(name, architecture)
            .is_some_and(|(found, version)| visible.get(&(name, found)) != Some(&version))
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
        let [_, updates] = self.rest.as_ref()?;
        find(updates, name, architecture)
    }
}

fn versions(said: &str) -> Versions<'_> {
    let version = |line| {
        let mut columns = str::split(line, '\t');
        let name = columns.next()?;
        Some(((name, columns.next()?), columns.next()?))
    };
    said.lines().filter_map(version).collect()
}

/// Three words for each update: `nginx.x86_64`, the version and the repository. A long word moves the next one to a new line.
fn versions_of_updates<'a>(said: &'a str) -> Versions<'a> {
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
fn find<'a>(
    versions: &Versions<'a>,
    name: &'a str,
    architecture: &'a str,
) -> Option<(&'a str, &'a str)> {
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
mod tests {
    use super::*;

    const NEWEST: &str =
        "bash\tx86_64\t5.1.8-10.el9\nnginx-core\tx86_64\t2:1.20.1-33.el9\ndocs\tnoarch\t2-1\n";

    fn said(visible: Option<&str>, updates: Option<&str>) -> Said {
        Said::with(NEWEST, visible, updates)
    }

    #[test]
    fn an_exclude_hides_only_its_newest_version() {
        let visible = "bash\tx86_64\t5.1.8-10.el9\nnginx-core\tx86_64\t2:1.20.1-32.el9\n";
        let said = said(Some(visible), Some(""));
        let offers = said.offers();
        assert!(offers.is_complete());
        assert!(!offers.is_hidden("bash", "x86_64"));
        // An older version is still there.
        assert!(offers.is_hidden("nginx-core", "x86_64"));
        assert!(offers.is_hidden("docs", "noarch"));
        // Nobody offers this package, so nobody hides it.
        assert!(!offers.is_hidden("local", "x86_64"));
        let newest = offers.newest("nginx-core", "x86_64");
        assert_eq!(newest, Some(("x86_64", "2:1.20.1-33.el9")));
    }

    #[test]
    fn without_each_answer_no_exclude_is_known() {
        for said in [
            said(None, Some("")),
            said(Some("bash\tx86_64\t1-1\n"), None),
        ] {
            let offers = said.offers();
            assert!(!offers.is_complete());
            assert!(!offers.is_hidden("bash", "x86_64"));
            assert!(!offers.is_hidden("docs", "noarch"));
            assert_eq!(offers.update("bash", "x86_64"), None);
            // A line of the version lock still needs this.
            assert!(offers.newest("bash", "x86_64").is_some());
        }
    }

    #[test]
    fn an_update_can_have_another_architecture() {
        let own = std::env::consts::ARCH;
        let updates = format!(
            "\na.i686  2-1  base\na.{own}  3-1  base\nb.noarch\n    4-1  base\nc.i686  5-1  base\n"
        );
        let said = said(Some(NEWEST), Some(&updates));
        let offers = said.offers();
        assert_eq!(offers.update("a", "noarch"), Some("3-1"));
        assert_eq!(offers.update("a", "i686"), Some("2-1"));
        assert_eq!(offers.update("b", own), Some("4-1"));
        assert_eq!(offers.update("c", own), None);
        assert_eq!(offers.update("d", own), None);
    }

    #[test]
    fn an_answer_can_have_more_than_updates() {
        let said = "\nkernel-core.x86_64   5.14.0-2.el9   baseos\njava-1.8.0-openjdk.x86_64\n    1:1.8.0-2.el9   appstream\n\
            Obsoleting Packages\nnew.noarch   9-1   base\n    old.noarch   1-1   @System\n";
        let notice = "Security: kernel-core-5.14.0-2.el9.x86_64 is an installed security update\n\
            Security: kernel-core-5.14.0-1.el9.x86_64 is the currently running version\n";
        let expected = [
            (("java-1.8.0-openjdk", "x86_64"), "1:1.8.0-2.el9"),
            (("kernel-core", "x86_64"), "5.14.0-2.el9"),
        ];
        assert_eq!(versions_of_updates(said), Versions::from(expected));
        assert_eq!(versions_of_updates(notice), Versions::new());
        assert_eq!(versions_of_updates(""), Versions::new());
    }

    /// The repository still has the older version for each architecture, and somebody excluded the newer one for only one.
    #[test]
    fn an_exclude_can_hide_the_first_version_of_another_architecture() {
        let own = std::env::consts::ARCH;
        let older = "p\tnoarch\t1-1\n";
        let newest = format!("{older}p\t{own}\t2-1\n");
        let updates = format!("p.{own}  2-1  base\n");
        let said = Said::with(&newest, Some(older), Some(&updates));
        let offers = said.offers();
        assert_eq!(offers.update("p", "noarch"), Some("2-1"));
        assert_eq!(offers.newest("p", "noarch"), Some((own, "2-1")));
        assert!(offers.is_hidden("p", "noarch"));
        let said = Said::with(&newest, Some(&newest), Some(&updates));
        assert!(!said.offers().is_hidden("p", "noarch"));
    }
}
