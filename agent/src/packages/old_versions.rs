//! The old versions of packages that a process still uses, also of the ones that somebody removed: the replaced files, their
//! packages and the log.

use std::collections::BTreeSet;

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

/// The packages that had the file, with the version of each one. Without an owner now, or with one that did not change then, it can be
/// from a package that somebody removed.
fn packages_of<'a>(
    file: &UsedFile,
    owner: Option<&'a Owner>,
    log: &'a Log,
    is_installed: impl Fn(&Owner) -> bool,
) -> Vec<(&'a Owner, Option<&'a str>)> {
    let version = |owner| file.replaced_at.and_then(|at| log.version_at(owner, at));
    let of_owner = owner.map(|owner| (owner, version(owner)));
    if let Some((owner, Some(version))) = of_owner {
        return vec![(owner, Some(version))];
    }
    let at = file.replaced_at;
    let at = at.filter(|_| is_in_a_folder_of_packages(&file.path));
    let removed = at.map_or_else(Vec::new, |at| log.removed_at(at, is_installed));
    if removed.is_empty() {
        return of_owner.into_iter().collect();
    }
    let removed = removed.into_iter();
    removed
        .map(|(package, version)| (package, Some(version)))
        .collect()
}

/// One entry for each different use. A file that no package has or had is no use.
pub async fn old_versions(files: &[UsedFile], known: &Known) -> Fact<Vec<OldVersion>> {
    let (installed, system) = match (&known.packages, known.system) {
        (Fact::Known(installed), Some(system)) => (installed, system),
        (Fact::Unknown(reason), _) => return Fact::Unknown(*reason),
        (Fact::Known(_), None) => return Fact::Unknown(Reason::Failed),
    };
    // Most Machines have none, and then no program has to start.
    if files.is_empty() {
        return Fact::Known(Vec::new());
    }
    let paths: BTreeSet<_> = files.iter().map(|one| one.path.as_str()).collect();
    let owners = match owners(system, &paths, installed).await {
        Ok(owners) => owners,
        Err(reason) => return Fact::Unknown(reason),
    };
    if owners.is_empty() && !paths.iter().any(|path| is_in_a_folder_of_packages(path)) {
        return Fact::Known(Vec::new());
    }
    let log = Log::read(system).await;
    let names = installed
        .iter()
        .map(|one| (one.name.as_str(), one.architecture.as_str()));
    let names: BTreeSet<_> = names.collect();
    let is_installed = |one: &Owner| names.contains(&(&one.name, &one.architecture));
    let used = files.iter().flat_map(|file| {
        let owner = owners.get(file.path.as_str());
        let packages = packages_of(file, owner, &log, is_installed).into_iter();
        packages.map(|(package, version)| OldVersion {
            package: clean(&package.name),
            architecture: clean(&package.architecture),
            version: version.map(clean),
            process: file.process.clone(),
            service: file.service.clone(),
            runs_virtual_machines: file.runs_virtual_machines,
            is_first_process: file.is_first_process,
        })
    });
    let used: BTreeSet<_> = used.collect();
    Fact::of_list(used.into_iter().collect())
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

    #[test]
    fn a_file_without_an_owner_has_the_package_that_somebody_removed() {
        let log = Log::of(PackageSystem::Dpkg, DPKG, &TimeZone::UTC);
        let found = |path: &str, time: &str, owner: Option<&Owner>| {
            let at = time.parse::<jiff::Timestamp>().unwrap().as_second();
            let file = UsedFile {
                path: path.to_owned(),
                replaced_at: Some(at),
                process: "nginx".to_owned(),
                service: None,
                runs_virtual_machines: false,
                is_first_process: false,
            };
            let found = packages_of(&file, owner, &log, |one| one.name != "libssl3");
            let found = found.into_iter();
            let found =
                found.map(|(one, version)| format!("{} {}", one.name, version.unwrap_or("?")));
            found.collect::<Vec<_>>()
        };
        let (library, removed) = ("/usr/lib/libssl.so.3", "2026-12-31T05:00:01Z");
        for path in [library, "/lib64/a", "/bin/a", "/sbin/a", "/lib/a"] {
            assert_eq!(found(path, removed, None), ["libssl3 3.0.2"], "{path}");
        }
        for path in ["/usr/local/lib/a", "/opt/a", "/home/lib/a", "/usrlocal/a"] {
            assert!(found(path, removed, None).is_empty(), "{path}");
        }
        assert!(found(library, "2026-12-31T06:00:00Z", None).is_empty());
        // Another package has the same path now, for example `libssl3t64` in place of `libssl3`.
        let new = owner("libssl3t64");
        assert_eq!(found(library, removed, Some(&new)), ["libssl3 3.0.2"]);
        let unknown = found(library, "2026-12-31T06:00:00Z", Some(&new));
        assert_eq!(unknown, ["libssl3t64 ?"]);
        // An owner that changed then had the file.
        let tool = owner("tool");
        assert_eq!(
            found("/usr/bin/tool", "2026-12-31T05:30:01Z", Some(&tool)),
            ["tool 1"]
        );
    }
}
