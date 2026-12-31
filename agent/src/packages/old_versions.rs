//! The old versions of packages that a process still uses, also of the ones that somebody removed: the replaced files, their
//! packages and the log.

use std::collections::{BTreeMap, BTreeSet};

use infra_protocol::{Fact, OldVersion, Reason, clean};

use super::Known;
use super::logs::Log;
use super::owners::{Owner, owners};
use crate::facts::UsedFile;

/// The folders in which only packages have files. NOTE: `/usr/local` is for the owner of the Machine.
const FOLDERS_OF_PACKAGES: [&str; 4] = ["/usr/", "/lib", "/bin/", "/sbin/"];
const FOLDER_OF_THE_OWNER: &str = "/usr/local/";

fn is_in_a_folder_of_packages(path: &str) -> bool {
    let mut folders = FOLDERS_OF_PACKAGES.iter();
    folders.any(|folder| path.starts_with(folder)) && !path.starts_with(FOLDER_OF_THE_OWNER)
}

/// What a report says about the old versions in use.
pub struct Uses {
    pub old_versions: Fact<Vec<OldVersion>>,
    /// Whether each replaced file has its package. Else one that somebody removed can still be in use.
    pub are_removed_packages_known: bool,
}

impl Uses {
    pub const fn unknown(reason: Reason) -> Self {
        Self {
            old_versions: Fact::Unknown(reason),
            are_removed_packages_known: false,
        }
    }
}

/// The packages that had the file, with the version of each one. Without an owner now, or with one that did not change then, the log
/// decides: somebody can have removed the package, or its update has no such file.
fn packages_of<'a>(
    file: &UsedFile,
    owner: Option<&'a Owner>,
    log: &'a Log,
) -> Vec<(&'a Owner, Option<&'a str>)> {
    let version = |owner| file.replaced_at.and_then(|at| log.version_at(owner, at));
    let of_owner = owner.map(|owner| (owner, version(owner)));
    if let Some((owner, Some(version))) = of_owner {
        return vec![(owner, Some(version))];
    }
    let at = file.replaced_at;
    let at = at.filter(|_| is_in_a_folder_of_packages(&file.path));
    let changed = at.map_or_else(Vec::new, |at| log.changed_at(at));
    if changed.is_empty() {
        return of_owner.into_iter().collect();
    }
    let changed = changed.into_iter();
    changed
        .map(|(package, version)| (package, Some(version)))
        .collect()
}

/// One entry for each different use. A file that no package has or had is no use.
fn uses_of(files: &[UsedFile], owners: &BTreeMap<&str, Owner>, log: &Log) -> Uses {
    let mut used = BTreeSet::new();
    let mut are_removed_packages_known = true;
    for file in files {
        let packages = packages_of(file, owners.get(file.path.as_str()), log);
        are_removed_packages_known &=
            !packages.is_empty() || !is_in_a_folder_of_packages(&file.path);
        used.extend(packages.into_iter().map(|(package, version)| OldVersion {
            package: clean(&package.name),
            architecture: clean(&package.architecture),
            version: version.map(clean),
            process: file.process.clone(),
            service: file.service.clone(),
            runs_virtual_machines: file.runs_virtual_machines,
            is_first_process: file.is_first_process,
        }));
    }
    Uses {
        old_versions: Fact::of_list(used.into_iter().collect()),
        are_removed_packages_known,
    }
}

pub async fn old_versions(files: &[UsedFile], known: &Known) -> Uses {
    let (installed, system) = match (&known.packages, known.system) {
        (Fact::Known(installed), Some(system)) => (installed, system),
        (Fact::Unknown(reason), _) => return Uses::unknown(*reason),
        (Fact::Known(_), None) => return Uses::unknown(Reason::Failed),
    };
    let paths: BTreeSet<_> = files.iter().map(|one| one.path.as_str()).collect();
    // Most Machines have none, and then no program has to start.
    let owners = if paths.is_empty() {
        BTreeMap::new()
    } else {
        match owners(system, &paths, installed).await {
            Ok(owners) => owners,
            Err(reason) => return Uses::unknown(reason),
        }
    };
    let log = if owners.is_empty() && !paths.iter().any(|path| is_in_a_folder_of_packages(path)) {
        Log::empty(system)
    } else {
        Log::read(system).await
    };
    uses_of(files, &owners, &log)
}

#[cfg(test)]
mod tests {
    use jiff::tz::TimeZone;

    use super::super::PackageSystem;
    use super::*;

    const DPKG: &str = "2026-12-31 05:00:00 remove libssl3:amd64 3.0.2 <none>
2026-12-31 05:30:00 upgrade tool:amd64 1 2
";

    fn owner(name: &str) -> Owner {
        Owner {
            name: name.to_owned(),
            architecture: "amd64".to_owned(),
        }
    }

    fn file(path: &str, time: &str) -> UsedFile {
        UsedFile {
            path: path.to_owned(),
            replaced_at: Some(time.parse::<jiff::Timestamp>().unwrap().as_second()),
            process: "nginx".to_owned(),
            service: None,
            runs_virtual_machines: false,
            is_first_process: false,
        }
    }

    const LIBRARY: &str = "/usr/lib/libssl.so.3";
    const REMOVED: &str = "2026-12-31T05:00:01Z";
    const LONG_AFTER: &str = "2026-12-31T06:00:00Z";

    /// Each package with its version, and whether each file has one.
    fn found(file: UsedFile, owner: Option<Owner>) -> (Vec<String>, bool) {
        let log = Log::of(PackageSystem::Dpkg, DPKG, &TimeZone::UTC);
        let path = file.path.clone();
        let owners = owner.map(|owner| (path.as_str(), owner));
        let uses = uses_of(
            std::slice::from_ref(&file),
            &owners.into_iter().collect(),
            &log,
        );
        let old = uses.old_versions.known().unwrap().iter();
        let old = old.map(|one| {
            let version = one.version.as_deref().unwrap_or("?");
            format!("{} {version}", one.package)
        });
        (old.collect(), uses.are_removed_packages_known)
    }

    #[test]
    fn a_file_without_an_owner_has_the_package_that_somebody_removed() {
        let removed = || (vec!["libssl3 3.0.2".to_owned()], true);
        for path in [LIBRARY, "/lib64/a", "/bin/a", "/sbin/a", "/lib/a"] {
            assert_eq!(found(file(path, REMOVED), None), removed(), "{path}");
        }
        for path in ["/usr/local/lib/a", "/opt/a", "/home/lib/a", "/usrlocal/a"] {
            assert_eq!(found(file(path, REMOVED), None), (vec![], true), "{path}");
        }
        // Another package has the same path now, for example `libssl3t64` in place of `libssl3`.
        let new = || Some(owner("libssl3t64"));
        assert_eq!(found(file(LIBRARY, REMOVED), new()), removed());
        let unknown = found(file(LIBRARY, LONG_AFTER), new());
        assert_eq!(unknown, (vec!["libssl3t64 ?".to_owned()], true));
        // An owner that changed then had the file. An update without this file had it too.
        let time = "2026-12-31T05:30:01Z";
        for own in [Some(owner("tool")), None] {
            let found = found(file("/usr/bin/tool", time), own);
            assert_eq!(found, (vec!["tool 1".to_owned()], true));
        }
    }

    #[test]
    fn a_file_that_no_log_explains_can_be_from_a_removed_package() {
        assert_eq!(found(file(LIBRARY, LONG_AFTER), None), (vec![], false));
        let mut without_time = file(LIBRARY, REMOVED);
        without_time.replaced_at = None;
        assert_eq!(found(without_time, None), (vec![], false));
    }
}
