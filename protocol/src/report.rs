//! What a report says about a Machine. Each field has a fixed meaning, and none has a command line, an environment variable
//! or the content of a file.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

/// The longest list in a report.
pub const LIST_LIMIT: usize = 20_000;
/// The most origins of one package, for its own version and again for the others.
pub const ORIGINS_LIMIT: usize = 100;
/// The longest text in a report, in characters.
pub const TEXT_LIMIT: usize = 256;

/// NOTE: no `Debug` here and in `Facts`, so that no log can have a report by accident.
#[derive(Clone, Deserialize, Serialize)]
pub struct Report {
    pub protocol_version: NonZeroU32,
    /// These two are the ones of `AgentRequest`.
    pub session_id: String,
    pub request_number: u64,
    /// NOTE: the Server only compares it. The certificate says who the Agent is.
    pub machine_id: String,
    pub agent_version: String,
    pub facts: Facts,
}

/// NOTE: the database keeps this too, also from a Machine that is off for long. So a later field needs a default.
#[derive(Clone, Deserialize, Serialize)]
pub struct Facts {
    pub system: System,
    /// Another one after each start of the Machine.
    pub boot_id: String,
    pub running_kernel: String,
    /// The version of its package, as the kernel says it about itself. `None` for a kernel that does not say it.
    #[serde(default)]
    pub running_kernel_version: Option<String>,
    /// The one that the next start of the Machine uses.
    pub next_kernel: Fact<String>,
    /// How many run now, also in containers.
    pub virtual_machines: u32,
    // NOTE: without its own reader, serde takes a missing field as `None` too.
    #[serde(deserialize_with = "Option::deserialize")]
    pub managed_node: Option<ManagedNode>,
    /// The version of all package repositories that this Machine uses, for example `2023.12.20261219`, or `latest`. `None`
    /// for a system whose repositories have no version.
    #[serde(default)]
    pub repository_version: Option<String>,
    pub services: Fact<Vec<Service>>,
    pub packages: Fact<Vec<Package>>,
    pub updates: Fact<Vec<Update>>,
    /// When a package source published the newest list of `apt`, in seconds since 1970. NOTE: the clock of the Machine has no
    /// part in it, so an age would be wrong on a Machine with a wrong clock.
    #[serde(default)]
    pub package_lists_published_at: Option<u64>,
    pub snaps: Fact<Vec<Snap>>,
    /// The replaced files of packages that a process still runs. An older Agent does not look for them.
    #[serde(default = "Fact::not_said")]
    pub old_versions: Fact<Vec<OldVersion>>,
    /// Whether the Agent knows the package of each replaced file. Else one that somebody removed can still be in use. An older Agent
    /// does not look for them.
    #[serde(default)]
    pub are_removed_packages_known: bool,
}

/// A part of a report that can be missing, and then has its reason.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Fact<T> {
    Known(T),
    Unknown(Reason),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The program of this part failed, was too slow or said too much.
    Failed,
    /// Nobody ran `apt-get update` or `dnf makecache`.
    NoPackageLists,
    NoSystemd,
    /// This Agent cannot read the packages of this system.
    UnsupportedSystem,
    /// Somebody chose another entry of the boot menu.
    OwnChoice,
    NoBootMenu,
    /// A reason of a newer Agent.
    #[serde(other)]
    Other,
}

/// From `os-release`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct System {
    /// For example `ubuntu`.
    pub id: String,
    /// For example `24.04`. Empty for a system without versions.
    pub version: String,
    /// For a person, for example `Ubuntu 24.04.3 LTS`.
    pub name: String,
    /// For example `x86_64`.
    pub architecture: String,
    /// The system is one image, for example of `rpm-ostree` or `bootc`, so no package gets an update alone.
    #[serde(default)]
    pub is_image_based: bool,
}

/// A Kubernetes node that a cloud manages.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedNode {
    Eks,
    Aks,
    Gke,
    /// One that only a newer Agent knows.
    #[serde(other)]
    Other,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Service {
    pub name: String,
    /// The `ActiveState` of systemd, for example `active`.
    pub state: String,
    /// The `SubState` of systemd, for example `running`.
    pub sub_state: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Package {
    pub name: String,
    /// As the package system prints it. The one of an `rpm` begins with its epoch when that is not 0, for example `1:1.24-5.el9`.
    pub version: String,
    pub architecture: String,
    /// The name of the source package. Empty when the package does not say it.
    pub source: String,
    /// The version of the source package, which can differ from `version`. The one of an `rpm` has no epoch. Empty when the
    /// package does not say it.
    #[serde(default)]
    pub source_version: String,
    /// The name and the stream of the module that has this package, for example `nginx:1.24`.
    #[serde(default)]
    pub module_stream: Option<String>,
    /// The `Origin` of each release that offers this version. An empty text is a release that does not name its origin.
    /// For an `rpm` it is the `Vendor` in the package itself, or nothing.
    pub origins: Vec<String>,
    /// The same for each other version of this package. Always empty for an `rpm`.
    pub other_origins: Vec<String>,
    /// The part of `other_origins` that offers a higher version than this one.
    #[serde(default)]
    pub newer_origins: Vec<String>,
    pub is_held: bool,
}

/// An offered version of an installed package, also of one that is held.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Update {
    pub name: String,
    pub architecture: String,
    pub version: String,
    /// The source package of this version. Empty when the package system does not say it.
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub source_version: String,
    /// As `origins` of a package, for this version.
    #[serde(default)]
    pub origins: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Snap {
    pub name: String,
    pub version: String,
}

/// An old version of a package that a process still uses after an update, or after somebody removed the package.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct OldVersion {
    pub package: String,
    pub architecture: String,
    /// As `version` of a package. `None` when the Agent cannot find it out.
    pub version: Option<String>,
    /// Linux keeps only the first 15 bytes of its name.
    pub process: String,
    /// For example `nginx.service`. `None` for a process without one.
    pub service: Option<String>,
    /// A process of this service is a virtual machine.
    pub runs_virtual_machines: bool,
    /// Process 1, which is systemd on a Machine.
    pub is_first_process: bool,
}

/// The answer to a report. The Agent only needs to know that it arrived.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReportAnswer {}

impl<T> Fact<Vec<T>> {
    /// A list that is too long for a report is a part that failed, so that the other parts still arrive.
    pub fn of_list(list: Vec<T>) -> Self {
        if list.len() > LIST_LIMIT {
            Self::Unknown(Reason::Failed)
        } else {
            Self::Known(list)
        }
    }

    /// Whether the list and each text in it keep the limits.
    fn permits<const N: usize>(&self, texts: impl Fn(&T) -> [&String; N]) -> bool {
        self.known().is_none_or(|list| {
            list.len() <= LIST_LIMIT && list.iter().flat_map(texts).all(|text| is_text(text))
        })
    }
}

impl<T> Fact<T> {
    /// For an older Agent.
    fn not_said() -> Self {
        Self::Unknown(Reason::Other)
    }

    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown(_) => None,
        }
    }

    pub fn reason(&self) -> Option<Reason> {
        match self {
            Self::Known(_) => None,
            Self::Unknown(reason) => Some(*reason),
        }
    }
}

impl Report {
    /// Whether each text and each list keeps the limits. The types already say the rest.
    pub fn is_permitted(&self) -> bool {
        let facts = &self.facts;
        let system = &facts.system;
        let own = [
            &self.machine_id,
            &self.agent_version,
            &system.id,
            &system.version,
            &system.name,
            &system.architecture,
            &facts.boot_id,
            &facts.running_kernel,
        ];
        let packages = || facts.packages.known().into_iter().flatten();
        let old_versions = || facts.old_versions.known().into_iter().flatten();
        let mut texts = own
            .into_iter()
            .chain(facts.next_kernel.known())
            .chain(&facts.running_kernel_version)
            .chain(&facts.repository_version)
            .chain(packages().filter_map(|one| one.module_stream.as_ref()))
            .chain(old_versions().flat_map(|one| one.version.iter().chain(&one.service)));
        let updates = facts.updates.known().into_iter().flatten();
        let mut origins = packages()
            .flat_map(|one| [&one.origins, &one.other_origins, &one.newer_origins])
            .chain(updates.map(|one| &one.origins));
        let is_permitted = |origins: &Vec<String>| {
            origins.len() <= ORIGINS_LIMIT && origins.iter().all(|text| is_text(text))
        };
        texts.all(|text| is_text(text))
            && origins.all(is_permitted)
            && facts
                .services
                .permits(|one| [&one.name, &one.state, &one.sub_state])
            && facts.packages.permits(|one| {
                [
                    &one.name,
                    &one.version,
                    &one.architecture,
                    &one.source,
                    &one.source_version,
                ]
            })
            && facts.updates.permits(|one| {
                [
                    &one.name,
                    &one.architecture,
                    &one.version,
                    &one.source,
                    &one.source_version,
                ]
            })
            && facts.snaps.permits(|one| [&one.name, &one.version])
            && facts
                .old_versions
                .permits(|one| [&one.package, &one.architecture, &one.process])
    }
}

fn is_text(text: &str) -> bool {
    text.chars().count() <= TEXT_LIMIT && !text.chars().any(char::is_control)
}

/// The part of a text that a report permits: without control characters, and cut at the limit.
pub fn clean(text: &str) -> String {
    let signs = text.chars().filter(|sign| !sign.is_control());
    signs.take(TEXT_LIMIT).collect()
}

#[cfg(test)]
mod tests;
