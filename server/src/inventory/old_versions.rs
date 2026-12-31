//! The old versions of a Machine that a process still uses, by their package, with what each one needs.

use std::collections::BTreeMap;

use infra_protocol::{Fact, OldVersion, Package};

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

/// `None` when the Agent does not know them. NOTE: a version that is installed again, or still, is no old one.
pub fn in_use<'a>(
    known: &'a Fact<Vec<OldVersion>>,
    installed: &'a [Package],
) -> Option<BTreeMap<Key<'a>, Vec<OldInUse>>> {
    let mut versions: BTreeMap<Key, Vec<&str>> = BTreeMap::new();
    for one in installed {
        let own = versions.entry((&one.name, &one.architecture)).or_default();
        own.push(&one.version);
    }
    let mut uses: BTreeMap<(Key, Option<&str>), Vec<&OldVersion>> = BTreeMap::new();
    for one in known.known()? {
        let key = (one.package.as_str(), one.architecture.as_str());
        let old = one.version.as_deref();
        let is_old = |installed: &Vec<&str>| old.is_none_or(|old| !installed.contains(&old));
        if versions.get(&key).is_some_and(is_old) {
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
    let without_epoch = |version: &str| {
        let rest = version.split_once(':').map(|(_, rest)| rest);
        rest.unwrap_or(version).to_owned()
    };
    let source_version = if installed.source_version == installed.version {
        version.to_owned()
    } else if installed.source_version == without_epoch(&installed.version) {
        without_epoch(version)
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
        let found = in_use(&known, &installed).unwrap();
        assert_eq!(found.len(), 1, "nobody installed the one of i386");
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
        assert!(in_use(&unknown, &installed).is_none());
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
        // A build of its own, and a source with another number.
        for source in ["3-1", "9.0-1", ""] {
            assert_eq!(old(package("3-1+b1", source), "2-1"), None, "{source}");
        }
    }
}
