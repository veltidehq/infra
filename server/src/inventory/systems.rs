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
