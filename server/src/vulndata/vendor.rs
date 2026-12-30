//! The vendor whose word a severity is, for each system.

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Vendor {
    Ubuntu,
    Debian,
    RedHat,
    Oracle,
    Amazon,
}

impl Vendor {
    /// `system` is the ID of a system that Infra supports.
    /// NOTE: Grype compares Rocky Linux and AlmaLinux with the data of Red Hat, so the word is from there.
    pub fn of(system: &str) -> Option<Self> {
        match system {
            "ubuntu" => Some(Self::Ubuntu),
            "debian" => Some(Self::Debian),
            "rhel" | "rocky" | "almalinux" => Some(Self::RedHat),
            "ol" => Some(Self::Oracle),
            "amzn" => Some(Self::Amazon),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_systems_have_the_word_of_red_hat() {
        for (system, vendor) in [
            ("ubuntu", Some(Vendor::Ubuntu)),
            ("debian", Some(Vendor::Debian)),
            ("rhel", Some(Vendor::RedHat)),
            ("rocky", Some(Vendor::RedHat)),
            ("almalinux", Some(Vendor::RedHat)),
            ("ol", Some(Vendor::Oracle)),
            ("amzn", Some(Vendor::Amazon)),
            ("fedora", None),
        ] {
            assert_eq!(Vendor::of(system), vendor, "{system}");
        }
    }
}
