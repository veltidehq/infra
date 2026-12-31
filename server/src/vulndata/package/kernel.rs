//! Under which source and which version the vendor has a kernel in its data, and which packages bring one.

use super::{Format, Package, SourceInData};

/// What the name of an `rpm` with a kernel can have after `kernel`.
const KERNEL_WORDS: [&str; 5] = ["core", "rt", "uek", "64k", "debug"];
/// Higher than each number of an upload.
const ANY_UPLOAD: &str = "999999";

impl Package {
    pub fn source(&self) -> SourceInData {
        SourceInData {
            name: self.source_in_data().0,
            is_kernel: self.brings_kernel(),
        }
    }

    fn brings_kernel(&self) -> bool {
        if self.release.format == Format::Deb {
            return self.name.starts_with("linux-image-");
        }
        // For example `kernel`, `kernel-core`, `kernel-uek-core`, and `kernel6.12` of Amazon Linux.
        self.name.strip_prefix("kernel").is_some_and(|rest| {
            let is_version = |sign: char| sign.is_ascii_digit() || sign == '.';
            let mut words = rest.trim_start_matches(is_version).split('-');
            words.next() == Some("") && words.all(|word| KERNEL_WORDS.contains(&word))
        })
    }

    /// The source package that the vendor names in its data, and its version.
    pub(super) fn source_in_data(&self) -> (String, String) {
        let own = || (self.source.clone(), self.source_version.clone());
        if self.release.format != Format::Deb {
            return own();
        }
        if let Some(rest) = self.source.strip_prefix("linux-meta") {
            let version = if self.version.contains('-') {
                Some(self.version.clone())
            } else {
                kernel_of_metapackage(&self.version)
            };
            return version.map_or_else(own, |version| (format!("linux{rest}"), version));
        }
        let Some(rest) = self.source.strip_prefix("linux-signed") else {
            return own();
        };
        let architectures = ["-amd64", "-arm64"];
        let without = architectures.iter().find_map(|one| rest.strip_suffix(one));
        // The signed source has a version of its own, for example `6.12.100+1` for the package `6.12.100-1`.
        let name = format!("linux{}", without.unwrap_or(rest));
        (name, self.version.clone())
    }
}

/// On Ubuntu 22.04, the metapackage `5.15.0.217.182` brings a kernel `5.15.0-217.<upload>`.
/// NOTE: the vendor names the upload and the metapackage does not know it. One number before it has only one upload.
fn kernel_of_metapackage(version: &str) -> Option<String> {
    // The one of a newer kernel for an older release has an end, for example `~20.04.1`.
    let version = version.split('~').next().unwrap_or(version);
    let numbers: Vec<_> = version.split('.').collect();
    let is_number = |one: &&str| !one.is_empty() && one.bytes().all(|sign| sign.is_ascii_digit());
    let [first, second, third, abi, _] = numbers[..] else {
        return None;
    };
    let is_kernel = numbers.iter().all(is_number);
    is_kernel.then(|| format!("{first}.{second}.{third}-{abi}.{ANY_UPLOAD}"))
}
