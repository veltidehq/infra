//! A package as Grype compares it: its release, the check of each text, its key, and its entry in the input.

use aws_lc_rs::digest::{SHA256, digest};
use infra_protocol::System;
use serde_json::{Value, json};

use super::found::State;

/// NOTE: the Agent cuts a text at 256 signs, so one of this length is possibly not complete.
const TEXT_LIMIT: usize = 255;
/// The versions of RHEL with extended updates that the data knows.
const EXTENDED_UPDATES: [&str; 12] = [
    "8.1", "8.2", "8.4", "8.6", "8.8", "9.0", "9.2", "9.4", "9.6", "9.8", "10.0", "10.2",
];
/// What the name of an `rpm` with a kernel can have after `kernel`.
const KERNEL_WORDS: [&str; 4] = ["core", "rt", "uek", "64k"];
/// The channels of the data with longer updates: of Ubuntu and of RHEL.
const ESM: &str = "+esm";
const EUS: &str = "+eus";
/// Old packages with many vulnerabilities in each release. Without a match for them, the release has no data.
/// NOTE: Grype gives no error for a release that it does not know, only an empty answer.
const CONTROLS: [&str; 2] = ["openssl", "glibc"];

pub type Key = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Format {
    Deb,
    Rpm,
}

/// The source package under which the vendor has a package in its data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceInData {
    pub name: String,
    /// The package brings the kernel itself. Several versions of it can be installed, and a new one is often another package.
    /// NOTE: Grype never finds a vulnerability for the headers of a kernel, so they say nothing about the kernel.
    pub is_kernel: bool,
}

/// The release of the data for a package. Two packages of one Machine can have different ones.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Release {
    system: &'static str,
    format: Format,
    /// `None` when Infra cannot say which data belongs to it.
    version: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Package {
    pub release: Release,
    pub name: String,
    pub version: String,
    pub architecture: String,
    pub source: String,
    pub source_version: String,
    pub module_stream: Option<String>,
}

impl Release {
    fn of(system: &System, package_version: &str) -> Self {
        let whole = system.version.as_str();
        let numbers: Vec<_> = whole.split('.').collect();
        let is_number =
            |one: &&str| !one.is_empty() && one.bytes().all(|sign| sign.is_ascii_digit());
        let is_version = numbers.iter().all(is_number);
        let major = is_version.then(|| numbers[0].to_owned());
        let (name, format, version) = match system.id.as_str() {
            // NOTE: with the year alone, Grype mixes the data of both releases of the year.
            "ubuntu" => {
                let version = (is_version && numbers.len() > 1).then(|| whole.to_owned());
                // For a build without this mark, the fixes of the channel would hide vulnerabilities.
                let has_channel = package_version.contains("esm");
                let version = version.map(|one| one + if has_channel { ESM } else { "" });
                ("ubuntu", Format::Deb, version)
            }
            "debian" => ("debian", Format::Deb, major),
            "rhel" if is_extended_update(whole, package_version) => {
                ("rhel", Format::Rpm, Some(format!("{whole}{EUS}")))
            }
            "rhel" => ("rhel", Format::Rpm, major),
            "rocky" => ("rocky", Format::Rpm, major),
            "almalinux" => ("almalinux", Format::Rpm, major),
            "ol" => ("ol", Format::Rpm, major),
            "amzn" => ("amzn", Format::Rpm, major),
            _ => ("unknown", Format::Rpm, None),
        };
        Self {
            system: name,
            format,
            version,
        }
    }

    /// As the database has it, for example `ubuntu 24.04+esm`.
    pub fn text(&self) -> String {
        match &self.version {
            Some(version) => format!("{} {version}", self.system),
            None => self.system.to_owned(),
        }
    }

    /// Whether the vendor gives longer updates to a Machine with such a package than to each other one.
    pub fn has_extended_updates(&self) -> bool {
        let version = self.version.as_deref().unwrap_or_default();
        version.ends_with(ESM) || version.ends_with(EUS)
    }

    pub fn number_of_controls(&self) -> usize {
        CONTROLS.len()
    }

    /// The input of Grype in the form of Syft: first the control packages and then these ones. The ID of each is its place.
    pub fn input(&self, packages: &[Package]) -> Value {
        let controls = CONTROLS.map(|name| self.control(name));
        let all = controls.iter().chain(packages).enumerate();
        let artifacts: Vec<_> = all.map(|(place, one)| one.entry(place)).collect();
        json!({
            "artifacts": artifacts,
            "artifactRelationships": [],
            "source": {"id": "infra", "name": "infra", "version": "", "type": "directory", "metadata": {"path": "/"}},
            "distro": {"id": self.system, "versionID": self.version, "name": self.system},
            "descriptor": {"name": "infra", "version": "1"},
            "schema": {
                "version": "16.0.0",
                "url": "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.0.0.json",
            },
        })
    }

    fn control(&self, name: &str) -> Package {
        let (version, architecture) = match self.format {
            Format::Deb => ("0", "amd64"),
            Format::Rpm => ("0-0", "x86_64"),
        };
        Package {
            release: self.clone(),
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: architecture.to_owned(),
            source: name.to_owned(),
            source_version: version.to_owned(),
            module_stream: None,
        }
    }
}

/// Whether a build comes from the extended updates of this version of RHEL, for example `el9_4` on 9.4.
/// NOTE: with them, Grype takes a build of another version for repaired when it is not.
fn is_extended_update(version: &str, package_version: &str) -> bool {
    let Some((major, minor)) = version.split_once('.') else {
        return false;
    };
    let has = |mark: String, end: fn(&str) -> bool| {
        let mut places = package_version.match_indices(&mark);
        places.any(|(place, mark)| end(&package_version[place + mark.len()..]))
    };
    EXTENDED_UPDATES.contains(&version)
        // Not `el8_10` for 8.1.
        && (has(format!(".el{major}_{minor}"), |rest| {
            !rest.starts_with(|sign: char| sign.is_ascii_digit())
        }) || has(format!("+el{major}.{minor}."), |_| true))
}

impl Package {
    pub fn new(system: &System, package: &infra_protocol::Package) -> Self {
        Self {
            release: Release::of(system, &package.version),
            name: package.name.clone(),
            version: package.version.clone(),
            architecture: package.architecture.clone(),
            source: package.source.clone(),
            source_version: package.source_version.clone(),
            module_stream: package.module_stream.clone(),
        }
    }

    /// As JSON, so that no two packages have the same text.
    pub fn key(&self) -> Key {
        let all = json!([
            self.release.text(),
            self.name,
            self.version,
            self.architecture,
            self.source,
            self.source_version,
            self.module_stream,
        ]);
        let mut key = Key::default();
        key.copy_from_slice(digest(&SHA256, all.to_string().as_bytes()).as_ref());
        key
    }

    /// Its match needs much more time than the one of another package.
    pub fn is_kernel(&self) -> bool {
        ["linux", "kernel"]
            .iter()
            .any(|name| self.source.starts_with(name))
    }

    /// The result of a package that Grype must not get.
    pub fn decided(&self) -> Option<State> {
        let texts = [
            &self.name,
            &self.version,
            &self.architecture,
            &self.source,
            &self.source_version,
        ];
        let is_module = |stream: &String| {
            let parts: Vec<_> = stream.split(':').collect();
            parts.len() == 2 && parts.iter().all(|part| is_permitted(part))
        };
        if self.release.version.is_none() {
            Some(State::NoData)
        } else if !texts.iter().all(|text| is_permitted(text))
            || !self.module_stream.as_ref().is_none_or(is_module)
        {
            Some(State::MatchFailed)
        } else {
            None
        }
    }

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
    fn source_in_data(&self) -> (String, &str) {
        let is_deb = self.release.format == Format::Deb;
        // The metapackage of a kernel of Ubuntu. NOTE: a version without a `-`, as on 22.04, is not the one of the kernel.
        let meta = self.source.strip_prefix("linux-meta");
        if let Some(rest) = meta.filter(|_| is_deb && self.version.contains('-')) {
            return (format!("linux{rest}"), &self.version);
        }
        let signed = self.source.strip_prefix("linux-signed");
        match signed.filter(|_| is_deb) {
            Some(rest) => {
                let architectures = ["-amd64", "-arm64"];
                let without = architectures.iter().find_map(|one| rest.strip_suffix(one));
                // The signed source has a version of its own, for example `6.12.100+1` for the package `6.12.100-1`.
                (format!("linux{}", without.unwrap_or(rest)), &self.version)
            }
            None => (self.source.clone(), &self.source_version),
        }
    }

    fn entry(&self, place: usize) -> Value {
        let (source, source_version) = self.source_in_data();
        let (kind, metadata_type, metadata) = match self.release.format {
            Format::Deb => (
                "deb",
                "dpkg-db-entry",
                json!({"package": self.name, "source": source, "version": self.version, "sourceVersion": source_version,
                    "architecture": self.architecture, "maintainer": "", "installedSize": 0, "files": []}),
            ),
            Format::Rpm => (
                "rpm",
                "rpm-db-entry",
                json!({"name": self.name, "version": self.version, "epoch": null, "architecture": self.architecture,
                    "release": "", "sourceRpm": format!("{source}-{source_version}.src.rpm"), "size": 0,
                    // NOTE: without a value, Grype would take each stream for possible.
                    "modularityLabel": self.module_stream.as_deref().unwrap_or_default(), "files": []}),
            ),
        };
        json!({"id": place.to_string(), "name": self.name, "version": self.version, "type": kind, "foundBy": "",
            "locations": [], "licenses": [], "language": "", "cpes": [], "purl": "", "metadataType": metadata_type,
            "metadata": metadata})
    }
}

/// Only signs that a real name or version has, so that no text can mean something to a program that reads the input.
fn is_permitted(text: &str) -> bool {
    let is_sign = |sign: u8| sign.is_ascii_alphanumeric() || b".+~:^_-".contains(&sign);
    text.len() <= TEXT_LIMIT
        && text.starts_with(|sign: char| sign.is_ascii_alphanumeric())
        && text.bytes().all(is_sign)
}

#[cfg(test)]
mod tests;
