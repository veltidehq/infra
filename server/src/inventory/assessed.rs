//! Which packages Infra will not assess, and why. Only this file decides it, from the origins that an Agent observed.
//! NOTE: an origin is what a package source says about itself. Infra trusts it as far as the Machine does.

use std::collections::BTreeMap;

use infra_protocol::Package;
use serde::Serialize;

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

/// The origins of the vendor of a system, by the `ID` in its `os-release`.
fn vendor_of(system: &str) -> Option<&'static [&'static str]> {
    match system {
        "ubuntu" => Some(&["Ubuntu", "UbuntuESM", "UbuntuESMApps"]),
        "debian" => Some(&["Debian"]),
        _ => None,
    }
}

/// The gap of each package in the same order. `None` for a package that Infra will assess.
pub fn gaps(system: &str, packages: &[Package]) -> Vec<Option<Gap>> {
    let Some(vendor) = vendor_of(system) else {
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
            origins: texts(origins),
            other_origins: texts(other_origins),
            is_held: false,
        }
    }

    fn gap(system: &str, origins: &[&str], other_origins: &[&str]) -> Option<Gap> {
        gaps(system, &[package("a", origins, other_origins)])[0]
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
        ];
        let expected = [
            None,
            None,
            Some(Gap::UnknownSource),
            None,
            Some(Gap::UnknownSource),
            Some(Gap::UnknownSource),
            Some(Gap::UnknownSource),
        ];
        assert_eq!(gaps("ubuntu", &packages), expected);
    }

    #[test]
    fn no_package_of_another_system_is_assessed() {
        for system in ["rocky", "linuxmint", "Ubuntu", ""] {
            let expected = Some(Gap::UnsupportedSystem);
            assert_eq!(gap(system, &["Ubuntu"], &["Debian"]), expected, "{system}");
        }
    }
}
