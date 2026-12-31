//! The old versions of a Machine that a process still uses, by their package, with what each one needs. Also of packages that
//! somebody removed.

use std::collections::{BTreeMap, BTreeSet};

use infra_protocol::{Fact, OldVersion, Package};

use super::kernels::{Kernel, without_epoch};
use super::restart::Restart;

/// The name and the architecture of a package.
type Key<'a> = (&'a str, &'a str);

pub struct OldInUse {
    /// `None` when nobody knows it.
    pub version: Option<String>,
    pub restart: Restart,
    /// The old version as a package for a match. `None` when a match is not possible or would be wrong.
    pub package: Option<Package>,
}

/// `None` when the Agent does not know them. NOTE: a version that is installed again, or still, is no old one. A package that is not in
/// `installed` is one that somebody removed. `kernels` has one for each installed package. The use of a kernel is known without a
/// process, so those have none here.
pub fn in_use<'a>(
    known: &'a Fact<Vec<OldVersion>>,
    installed: &'a [Package],
    kernels: &[Option<Kernel>],
) -> Option<BTreeMap<Key<'a>, Vec<OldInUse>>> {
    let mut versions: BTreeMap<Key, Vec<&str>> = BTreeMap::new();
    let mut of_kernels: BTreeSet<Key> = BTreeSet::new();
    for (one, kernel) in installed.iter().zip(kernels) {
        let key = (one.name.as_str(), one.architecture.as_str());
        if kernel.is_some() {
            of_kernels.insert(key);
        } else {
            versions.entry(key).or_default().push(&one.version);
        }
    }
    let mut uses: BTreeMap<(Key, Option<&str>), Vec<&OldVersion>> = BTreeMap::new();
    for one in known.known()? {
        let key = (one.package.as_str(), one.architecture.as_str());
        let old = one.version.as_deref();
        let is_installed = |old: &str| versions.get(&key).is_some_and(|all| all.contains(&old));
        if !of_kernels.contains(&key) && !old.is_some_and(is_installed) {
            uses.entry((key, old)).or_default().push(one);
        }
    }
    let mut found: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for ((key, version), uses) in uses {
        found.entry(key).or_default().push(OldInUse {
            version: version.map(str::to_owned),
            restart: Restart::of(key.0, uses),
            package: None,
        });
    }
    Some(found)
}

/// The old version as a package. `None` when the installed one does not say which version its source had then.
pub fn package_of(installed: &Package, version: &str) -> Option<Package> {
    // The signed source of a kernel has a version of its own, and the vendor names the one of the package.
    let is_signed_kernel = installed.source.starts_with("linux-signed");
    let source_version = if is_signed_kernel || installed.source_version == installed.version {
        version.to_owned()
    } else if installed.source_version == without_epoch(&installed.version) {
        without_epoch(version).to_owned()
    } else {
        return None;
    };
    Some(Package {
        version: version.to_owned(),
        source_version,
        ..installed.clone()
    })
}

#[cfg(test)]
mod tests {
    use infra_protocol::Reason;

    use super::super::restart::Needs;
    use super::super::restart::tests::used_by;
    use super::*;

    fn package(version: &str, source_version: &str) -> Package {
        Package {
            name: "libssl3t64".to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            source: "openssl".to_owned(),
            source_version: source_version.to_owned(),
            module_stream: None,
            origins: Vec::new(),
            other_origins: Vec::new(),
            newer_origins: Vec::new(),
            is_held: false,
        }
    }

    fn use_of(version: Option<&str>, name: &str) -> OldVersion {
        OldVersion {
            version: version.map(str::to_owned),
            ..used_by(name)
        }
    }

    #[test]
    fn each_old_version_has_its_own_users() {
        let mut of_i386 = use_of(Some("1"), "wine");
        of_i386.architecture = "i386".to_owned();
        let known = Fact::Known(vec![
            use_of(None, "tool"),
            use_of(Some("1"), "nginx.service"),
            use_of(Some("2"), "cron.service"),
            use_of(Some("2"), "sshd"),
            // Somebody installed the same version again.
            use_of(Some("3"), "php.service"),
            of_i386,
        ]);
        let installed = [package("3", "3")];
        let found = in_use(&known, &installed, &[None]).unwrap();
        let removed = &found[&("libssl3t64", "i386")];
        assert_eq!((found.len(), removed.len()), (2, 1), "it is not installed");
        assert!(removed[0].restart.others.contains("wine"));
        let found: Vec<_> = found[&("libssl3t64", "amd64")]
            .iter()
            .map(|one| {
                let restart = &one.restart;
                let names = restart.services.iter().chain(&restart.others);
                let names: Vec<_> = names.map(String::as_str).collect();
                (one.version.as_deref(), restart.needs, names.join(" "))
            })
            .collect();
        let expected = [
            (None, Needs::NoSafeRestart, "tool".to_owned()),
            (Some("1"), Needs::ServiceRestart, "nginx".to_owned()),
            (Some("2"), Needs::NoSafeRestart, "cron sshd".to_owned()),
        ];
        assert_eq!(found, expected);
        let unknown = Fact::Unknown(Reason::Other);
        assert!(in_use(&unknown, &installed, &[None]).is_none());
        let of_kernel = in_use(&known, &installed, &[Some(Kernel::Next)]).unwrap();
        let keys: Vec<_> = of_kernel.into_keys().collect();
        assert_eq!(keys, [("libssl3t64", "i386")]);
    }

    #[test]
    fn the_installed_version_says_how_its_source_counts() {
        let old = |installed: Package, version: &str| {
            package_of(&installed, version).map(|one| (one.version, one.source_version))
        };
        let both = |version: &str, source: &str| Some((version.to_owned(), source.to_owned()));
        assert_eq!(old(package("1:3", "1:3"), "1:2"), both("1:2", "1:2"));
        assert_eq!(old(package("1:3-1", "3-1"), "1:2-1"), both("1:2-1", "2-1"));
        assert_eq!(old(package("3-1", "3-1"), "2-1"), both("2-1", "2-1"));
        let mut image = package("6.12.57-1", "6.12.57+1");
        image.source = "linux-signed-amd64".to_owned();
        assert_eq!(old(image, "6.12.48-1"), both("6.12.48-1", "6.12.48-1"));
        // A build of its own, and a source with another number.
        for source in ["3-1", "9.0-1", ""] {
            assert_eq!(old(package("3-1+b1", source), "2-1"), None, "{source}");
        }
    }
}
