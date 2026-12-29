//! Which packages Infra will not assess, and why. Only this file decides it, from the origins that an Agent observed.
//! NOTE: an origin is what a package source, or an `rpm`, says about itself. Infra trusts it as far as the Machine does.

use std::collections::BTreeMap;

use infra_protocol::{Package, System};
use serde::Serialize;

use super::systems::vendors_of;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    Snap,
    /// Only package sources of others have it.
    OtherSource,
    /// Nobody knows where it comes from.
    UnknownSource,
    /// Infra has no vulnerability data for any package of this system.
    UnsupportedSystem,
}

/// The gap of each package in the same order. `None` for a package that Infra will assess.
pub fn gaps(system: &System, packages: &[Package]) -> Vec<Option<Gap>> {
    let Some(vendor) = vendors_of(system) else {
        return vec![Some(Gap::UnsupportedSystem); packages.len()];
    };
    let is_vendor = |origin: &String| vendor.contains(&origin.as_str());
    // Whether the vendor has a version of a package from this source, and whether somebody else has one.
    let mut of_sources: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
    for package in packages {
        let (has_vendor, has_other) = of_sources.entry(&package.source).or_default();
        // NOTE: also the installed versions, because each kernel is a package of its own with only one version.
        for origin in package.origins.iter().chain(&package.other_origins) {
            *(if is_vendor(origin) {
                &mut *has_vendor
            } else {
                &mut *has_other
            }) = true;
        }
    }
    let gap = |package: &Package| {
        if !package.origins.is_empty() {
            let is_offered = package.origins.iter().any(is_vendor);
            return (!is_offered).then_some(Gap::OtherSource);
        }
        // An `rpm` can have no source, and such packages have nothing to do with each other.
        if package.source.is_empty() {
            return Some(Gap::UnknownSource);
        }
        // A newer version can have taken the place of this one, and then nobody offers it any more.
        match of_sources.get(package.source.as_str()) {
            Some((true, false)) => None,
            Some((false, true)) => Some(Gap::OtherSource),
            _ => Some(Gap::UnknownSource),
        }
    };
    packages.iter().map(gap).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(source: &str, origins: &[&str], other_origins: &[&str]) -> Package {
        let texts = |texts: &[&str]| texts.iter().map(|&one| one.to_owned()).collect();
        Package {
            name: format!("{source}-tools"),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            source: source.to_owned(),
            module_stream: None,
            origins: texts(origins),
            other_origins: texts(other_origins),
            is_held: false,
        }
    }

    /// Each one with version 9, which only the RHEL family needs.
    fn system(id: &str) -> System {
        System {
            id: id.to_owned(),
            version: "9".to_owned(),
            name: "A system".to_owned(),
            architecture: "x86_64".to_owned(),
            is_image_based: false,
        }
    }

    fn gap(id: &str, origins: &[&str], other_origins: &[&str]) -> Option<Gap> {
        gaps(&system(id), &[package("a", origins, other_origins)])[0]
    }

    #[test]
    fn the_origin_of_the_installed_version_decides_first() {
        let other = Some(Gap::OtherSource);
        for (system, origins, expected) in [
            ("ubuntu", &["Ubuntu"][..], None),
            ("ubuntu", &["UbuntuESM"], None),
            ("ubuntu", &["UbuntuESMApps"], None),
            ("ubuntu", &["Docker", "Ubuntu"], None),
            ("ubuntu", &["Docker"], other),
            ("ubuntu", &["Debian"], other),
            // A source that does not say who it is.
            ("ubuntu", &[""], other),
            ("ubuntu", &["ubuntu"], other),
            ("debian", &["Debian"], None),
            ("debian", &["Ubuntu"], other),
            ("rocky", &["Rocky"], None),
            ("rocky", &["Rocky Enterprise Software Foundation"], None),
            ("rocky", &["Fedora Project"], other),
            ("almalinux", &["CloudLinux"], None),
            ("rocky", &["CloudLinux"], other),
            ("ol", &["Oracle"], None),
            ("rhel", &["Red Hat, Inc."], None),
        ] {
            // The other versions do not count then.
            for others in [&[][..], &["Ubuntu", "Debian"], &["Docker"]] {
                assert_eq!(gap(system, origins, others), expected, "{origins:?}");
            }
        }
    }

    #[test]
    fn the_other_versions_decide_when_nobody_offers_this_one() {
        for (origins, expected) in [
            (&["Ubuntu"][..], None),
            (&["Ubuntu", "UbuntuESM"], None),
            (&["Docker"], Some(Gap::OtherSource)),
            (&["", "Docker"], Some(Gap::OtherSource)),
            (&["Ubuntu", "Docker"], Some(Gap::UnknownSource)),
            (&[], Some(Gap::UnknownSource)),
        ] {
            assert_eq!(gap("ubuntu", &[], origins), expected, "{origins:?}");
        }
    }

    /// For example an old kernel: nobody offers any version of its package, and the newer kernel has the same source.
    #[test]
    fn all_packages_of_one_source_decide_together() {
        let packages = [
            package("linux", &[], &[]),
            package("linux", &["Ubuntu"], &[]),
            package("nginx", &[], &[]),
            package("nginx", &["Ubuntu"], &["Nginx"]),
            package("mixed", &[], &["Ubuntu"]),
            package("mixed", &[], &["Docker"]),
            package("local", &[], &[]),
            package("", &[], &[]),
            package("", &["Ubuntu"], &[]),
        ];
        let expected = [
            None,
            None,
            Some(Gap::UnknownSource),
            None,
            Some(Gap::UnknownSource),
            Some(Gap::UnknownSource),
            Some(Gap::UnknownSource),
            Some(Gap::UnknownSource),
            None,
        ];
        assert_eq!(gaps(&system("ubuntu"), &packages), expected);
    }

    #[test]
    fn no_package_of_another_system_is_assessed() {
        for system in ["fedora", "linuxmint", "Ubuntu", ""] {
            let expected = Some(Gap::UnsupportedSystem);
            assert_eq!(gap(system, &["Ubuntu"], &["Debian"]), expected, "{system}");
        }
    }
}
