//! Which systems Infra supports, with the names of their vendors. Only this file decides it, from what an Agent observed.

use infra_protocol::System;
use serde::Serialize;

/// Why Infra can read a system but cannot update it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CannotUpdate {
    ImageBased,
    UnsupportedSystem,
}

/// NOTE: also when Infra does not support the system, because no package of an image gets an update alone.
pub fn cannot_update(system: &System) -> Option<CannotUpdate> {
    if system.is_image_based {
        Some(CannotUpdate::ImageBased)
    } else if vendors_of(system).is_none() {
        Some(CannotUpdate::UnsupportedSystem)
    } else {
        None
    }
}

/// The origins that the packages of the vendor have. `None` for a system that Infra does not support.
/// NOTE: a vendor changes its name in an `rpm` from time to time, so one system has several.
pub fn vendors_of(system: &System) -> Option<&'static [&'static str]> {
    let major = system.version.split('.').next().unwrap_or_default();
    let is_rhel_family = ["8", "9", "10"].contains(&major);
    let vendors: &[_] = match system.id.as_str() {
        "ubuntu" => &["Ubuntu", "UbuntuESM", "UbuntuESMApps"],
        "debian" => &["Debian"],
        "rhel" if is_rhel_family => &["Red Hat, Inc."],
        "rocky" if is_rhel_family => &[
            "Rocky Enterprise Software Foundation",
            "Rocky",
            "Rocky Linux",
        ],
        // CloudLinux builds some packages of AlmaLinux 8.
        "almalinux" if is_rhel_family => &["AlmaLinux", "CloudLinux"],
        "ol" if is_rhel_family => &["Oracle America", "Oracle"],
        "amzn" if system.version == "2023" => &[
            "Amazon Linux",
            "Amazon.com",
            "Amazon",
            "Amazon Web Services, Inc",
        ],
        _ => return None,
    };
    Some(vendors)
}

/// The system and its release as the vendors count them, for example `ubuntu 24.04` and `rocky 9`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemRelease {
    pub system: String,
    pub release: String,
}

/// `None` for a system that Infra does not support, and for one without a version.
pub fn release_of(system: &System) -> Option<SystemRelease> {
    vendors_of(system)?;
    // Only a release of Ubuntu has two numbers.
    let numbers = if system.id == "ubuntu" { 2 } else { 1 };
    let release: Vec<_> = system.version.split('.').take(numbers).collect();
    let is_number = |one: &&str| !one.is_empty() && one.bytes().all(|sign| sign.is_ascii_digit());
    release.iter().all(is_number).then(|| SystemRelease {
        system: system.id.clone(),
        release: release.join("."),
    })
}

/// Each supported system with a version and its release. A new system needs a row here, and then a test asks for its vendor.
#[cfg(test)]
pub const RELEASES: [(&str, &str, &str); 9] = [
    ("ubuntu", "24.04", "ubuntu 24.04"),
    ("ubuntu", "24.04.1", "ubuntu 24.04"),
    ("debian", "13", "debian 13"),
    ("debian", "12.5", "debian 12"),
    ("rhel", "8.10", "rhel 8"),
    ("rocky", "9.9", "rocky 9"),
    ("almalinux", "10.3", "almalinux 10"),
    ("ol", "9.9", "ol 9"),
    ("amzn", "2023", "amzn 2023"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn system(id: &str, version: &str) -> System {
        System {
            id: id.to_owned(),
            version: version.to_owned(),
            name: "A system".to_owned(),
            architecture: "x86_64".to_owned(),
            is_image_based: false,
        }
    }

    #[test]
    fn infra_supports_only_these_systems() {
        for (id, versions) in [
            ("ubuntu", &["24.04", "14.04", ""][..]),
            ("debian", &["13", ""]),
            ("rhel", &["8.10", "9.9", "10.3", "9"]),
            ("rocky", &["8.10", "9.9", "10.3"]),
            ("almalinux", &["8.10", "9.9", "10.3"]),
            ("ol", &["8.10", "9.9", "10.3"]),
            ("amzn", &["2023"]),
        ] {
            for version in versions {
                assert_eq!(cannot_update(&system(id, version)), None, "{id} {version}");
            }
        }
        for (id, version) in [
            ("rocky", "7"),
            ("rhel", "7.9"),
            ("rhel", "11.0"),
            ("ol", ""),
            ("almalinux", "80"),
            ("amzn", "2"),
            ("amzn", "2023.12"),
            ("fedora", "43"),
            ("centos", "9"),
            ("opensuse-leap", "15.6"),
            ("sles", "15.6"),
            ("linuxmint", "22"),
            ("Ubuntu", "24.04"),
            ("", ""),
        ] {
            let expected = Some(CannotUpdate::UnsupportedSystem);
            assert_eq!(cannot_update(&system(id, version)), expected, "{id}");
        }
    }

    #[test]
    fn a_release_is_the_one_of_the_vendor() {
        let release = |id: &str, version: &str| {
            let release = release_of(&system(id, version));
            release.map(|one| format!("{} {}", one.system, one.release))
        };
        for (id, version, expected) in RELEASES {
            let found = release(id, version);
            assert_eq!(found.as_deref(), Some(expected), "{id} {version}");
        }
        for (id, version) in [
            ("fedora", "43"),
            ("rocky", "7"),
            ("debian", ""),
            ("debian", "sid"),
            ("ubuntu", "24."),
        ] {
            assert_eq!(release(id, version), None, "{id} {version}");
        }
    }

    #[test]
    fn an_image_is_the_reason_also_on_an_unsupported_system() {
        for id in ["rhel", "fedora"] {
            let image = System {
                is_image_based: true,
                ..system(id, "9.9")
            };
            assert_eq!(cannot_update(&image), Some(CannotUpdate::ImageBased));
        }
    }
}
