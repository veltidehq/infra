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

/// Whether one of these origins is the vendor of the system.
pub fn is_of_vendor(system: &System, origins: &[String]) -> bool {
    let vendors = vendors_of(system).unwrap_or_default();
    origins.iter().any(|one| vendors.contains(&one.as_str()))
}

/// Whether the installed version can come from the source of this other version.
/// NOTE: the version of each package of Debian Backports says so, for example `6.16.3-1~bpo13+1`. Else a kernel of Debian
/// would have an unknown source on each Machine with Backports when a newer one is out.
fn can_be_from(package: &Package, other: &str) -> bool {
    other != "Debian Backports" || package.version.contains("~bpo")
}

/// The gap of each package in the same order. `None` for a package that Infra will assess.
pub fn gaps(system: &System, packages: &[Package]) -> Vec<Option<Gap>> {
    if vendors_of(system).is_none() {
        return vec![Some(Gap::UnsupportedSystem); packages.len()];
    }
    let is_vendor = |origin: &String| is_of_vendor(system, std::slice::from_ref(origin));
    // Whether the vendor offers this or a newer version of a package from this source, and whether somebody else has any one.
    // NOTE: an older version of the vendor says nothing, because somebody can have removed the source of a foreign package.
    let mut of_sources: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
    for package in packages {
        let (has_vendor, has_other) = of_sources.entry(&package.source).or_default();
        // NOTE: also the installed versions, because each kernel is a package of its own with only one version.
        let mut own = package.origins.iter().chain(&package.newer_origins);
        *has_vendor |= own.any(is_vendor);
        let others = package.other_origins.iter();
        let others = others.filter(|other| can_be_from(package, other));
        *has_other |= package
            .origins
            .iter()
            .chain(others)
            .any(|origin| !is_vendor(origin));
    }
    let gap = |package: &Package| {
        if !package.origins.is_empty() {
            let is_offered = is_of_vendor(system, &package.origins);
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

    /// Each other version is a newer one.
    fn package(source: &str, origins: &[&str], other_origins: &[&str]) -> Package {
        let texts = |texts: &[&str]| texts.iter().map(|&one| one.to_owned()).collect();
        Package {
            name: format!("{source}-tools"),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            source: source.to_owned(),
            source_version: "1".to_owned(),
            module_stream: None,
            origins: texts(origins),
            other_origins: texts(other_origins),
            newer_origins: texts(other_origins),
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

    /// Item 207: `nginx` of nginx.org after somebody removed its package source, and Ubuntu has only an older one.
    #[test]
    fn an_older_version_of_the_vendor_says_nothing() {
        let removed = Package {
            newer_origins: Vec::new(),
            ..package("nginx", &[], &["Ubuntu"])
        };
        let unknown = Some(Gap::UnknownSource);
        assert_eq!(
            gaps(&system("ubuntu"), std::slice::from_ref(&removed)),
            [unknown]
        );
        // Another package of the same source that the vendor does offer.
        let offered = package("nginx", &["Ubuntu"], &[]);
        let both = [removed, offered];
        assert_eq!(gaps(&system("ubuntu"), &both), [None, None]);
        // An older version of somebody else is still a sign that this one is not from the vendor.
        let other = Package {
            newer_origins: vec!["Ubuntu".to_owned()],
            ..package("nginx", &[], &["Ubuntu", "Docker"])
        };
        assert_eq!(gaps(&system("ubuntu"), &[other]), [unknown]);
    }

    /// The cloud image of Debian has Backports, and nobody offers its kernel any more when a newer one is out.
    #[test]
    fn a_newer_version_in_debian_backports_says_nothing_about_one_of_debian() {
        let kernel = |version: &str, origins: &[&str]| Package {
            version: version.to_owned(),
            ..package("linux-signed-amd64", &[], origins)
        };
        let debian = system("debian");
        let gap = |package| gaps(&debian, &[package])[0];
        let both = &["Debian", "Debian Backports"][..];
        assert_eq!(gap(kernel("6.12.100-1", both)), None);
        let (backport, unknown) = ("6.16.3-1~bpo13+1", Some(Gap::UnknownSource));
        assert_eq!(gap(kernel(backport, both)), unknown);
        assert_eq!(gap(kernel("6.12.100-1", &["Debian", "Docker"])), unknown);
        // Only Backports has the package, so nobody knows where this version is from.
        assert_eq!(gap(kernel("6.12.100-1", &["Debian Backports"])), unknown);
        assert_eq!(
            gap(kernel(backport, &["Debian Backports"])),
            Some(Gap::OtherSource)
        );
    }

    #[test]
    fn no_package_of_another_system_is_assessed() {
        for system in ["fedora", "linuxmint", "Ubuntu", ""] {
            let expected = Some(Gap::UnsupportedSystem);
            assert_eq!(gap(system, &["Ubuntu"], &["Debian"]), expected, "{system}");
        }
    }
}
