//! A planted Machine: its packages, their answers and their offers.

use std::sync::Arc;

use infra_protocol::{OldVersion, Package, System};

use super::super::super::finding::Findings;
use super::super::*;
use crate::inventory::{Gap, Installed, Kernel, Offer, OldInUse, Restart};
use crate::vulndata::{FixState, Severity};

pub const BEFORE: &str = "2026-12-01T00:00:00.000000Z";
pub const NOW: &str = "2026-12-30T00:00:00.000000Z";

pub const OPENSSL: [&str; 3] = ["openssl", "3.0-1", "openssl"];
pub const LIBSSL: [&str; 3] = ["libssl3t64", "3.0-1", "openssl"];

/// A Machine whose packages have these answers.
#[derive(Default)]
pub struct Machine {
    pub installed: Vec<Installed>,
    answers: Vec<PackageAnswer>,
    /// The uses of packages that somebody removed.
    removed: BTreeMap<(String, String), Vec<OldInUse>>,
    are_uses_unknown: bool,
    are_updates_unknown: bool,
    proof: Proof,
}

pub fn package(name: &str, version: &str, source: &str) -> Package {
    Package {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: "amd64".to_owned(),
        source: source.to_owned(),
        source_version: version.to_owned(),
        module_stream: None,
        origins: vec!["Ubuntu".to_owned()],
        other_origins: Vec::new(),
        newer_origins: Vec::new(),
        is_held: false,
    }
}

/// `CVE-1` is fixed by the vendor, High and has a score of 7. The first sign of another text says something else.
fn vulnerability(text: &str) -> Vulnerability {
    let mut one = Vulnerability {
        id: text.trim_start_matches(['-', '?', '!']).to_owned(),
        severity: Severity::High,
        score: Some(7.0),
        fix: FixState::Fixed,
        fixed_in: Vec::new(),
        is_exploited: false,
    };
    match text.chars().next() {
        Some('-') => one.fix = FixState::NotFixed,
        Some('?') => {
            (one.fix, one.severity, one.score) = (FixState::Unknown, Severity::Unknown, None)
        }
        Some('!') => (one.fix, one.is_exploited) = (FixState::WontFix, true),
        _ => {}
    }
    one
}

/// `nginx.service` is a service, and each other name is a process without one.
fn restart(by: &[&str]) -> Restart {
    let uses = by.iter().map(|&name| OldVersion {
        package: String::new(),
        architecture: String::new(),
        version: None,
        process: name.to_owned(),
        service: name.ends_with(".service").then(|| name.to_owned()),
        runs_virtual_machines: false,
        is_first_process: false,
    });
    Restart::of("a package", &uses.collect::<Vec<_>>())
}

pub fn assessed(ids: &[&str]) -> PackageAnswer {
    PackageAnswer::Assessed(Arc::new(ids.iter().map(|id| vulnerability(id)).collect()))
}

impl Machine {
    pub fn with(mut self, [name, version, source]: [&str; 3], answer: PackageAnswer) -> Self {
        self.installed.push(Installed {
            package: package(name, version, source),
            gap: None,
            offer: None,
            kernel: None,
            old_versions: Vec::new(),
        });
        self.answers.push(answer);
        self
    }

    /// Also a kernel with this number in its name and its version.
    pub fn and_image(self, number: &str, answer: PackageAnswer) -> Self {
        let (name, version) = (format!("linux-image-{number}"), format!("6.8-{number}"));
        self.with([&name, &version, "linux-signed"], answer)
    }

    /// What the kernel of the last package is on the Machine.
    pub fn is(mut self, kernel: Kernel) -> Self {
        self.installed.last_mut().unwrap().kernel = Some(kernel);
        self
    }

    /// A kernel with this version runs, and the last package has its place.
    pub fn replaced(self, version: Option<&str>, answer: PackageAnswer) -> Self {
        let mut machine = self.with_use(version, Restart::of_kernel());
        if version.is_some() {
            machine.answers.push(answer);
        }
        machine
    }

    /// The last package has an offer of the vendor.
    pub fn offered(mut self, version: &str, answer: PackageAnswer) -> Self {
        let last = self.installed.last_mut().unwrap();
        let package = package(&last.package.name, version, "another-source");
        last.offer = Some(Offer {
            package,
            is_of_vendor: true,
        });
        self.answers.push(answer);
        self
    }

    /// These services and processes use an old version of the last package.
    pub fn in_use(self, version: &str, by: &[&str], answer: PackageAnswer) -> Self {
        let mut machine = self.with_use(Some(version), restart(by));
        machine.answers.push(answer);
        machine
    }

    /// The same, but nobody knows the version.
    pub fn unknown_in_use(self, by: &[&str]) -> Self {
        self.with_use(None, restart(by))
    }

    /// The Agent does not know what is in use.
    pub fn with_unknown_uses(self) -> Self {
        let mut machine = if self.installed.is_empty() {
            self
        } else {
            self.with_use(None, Restart::unknown())
        };
        machine.are_uses_unknown = true;
        machine
    }

    /// The Agent knows the uses of the installed packages only.
    pub fn with_unknown_removals(mut self) -> Self {
        self.are_uses_unknown = true;
        self
    }

    /// Somebody removed this package, and these services and processes still use it.
    pub fn removed_in_use(mut self, name: &str, version: &str, by: &[&str]) -> Self {
        let key = (name.to_owned(), "amd64".to_owned());
        self.removed.entry(key).or_default().push(OldInUse {
            version: Some(version.to_owned()),
            restart: restart(by),
            package: None,
        });
        self
    }

    /// The Agent does not know the updates.
    pub fn with_unknown_updates(mut self) -> Self {
        self.are_updates_unknown = true;
        self
    }

    pub fn in_conflict(mut self) -> Self {
        self.proof.is_in_conflict = true;
        self
    }

    /// The Machine reported for 24 hours after a fix on this date.
    pub fn confirms(mut self, date: &str) -> Self {
        self.proof.confirmed.insert(date.to_owned());
        self
    }

    fn with_use(mut self, version: Option<&str>, restart: Restart) -> Self {
        let mut last = self.installed.pop().unwrap();
        let mut old = std::mem::take(&mut last.old_versions);
        old.push(OldInUse {
            version: version.map(str::to_owned),
            restart,
            package: None,
        });
        self.installed.push(last.with_old_versions(old));
        self
    }

    pub fn held(mut self) -> Self {
        self.installed.last_mut().unwrap().package.is_held = true;
        self
    }

    /// Nobody knows where the last package comes from, so nothing says anything about it.
    pub fn with_gap(self) -> Self {
        self.with_reason(Gap::UnknownSource)
    }

    pub fn with_reason(mut self, gap: Gap) -> Self {
        self.installed.last_mut().unwrap().gap = Some(gap);
        self.answers.pop();
        self
    }

    pub fn software(installed: Option<Vec<Installed>>) -> Software {
        Software {
            system: System {
                id: "ubuntu".to_owned(),
                version: "24.04".to_owned(),
                name: String::new(),
                architecture: String::new(),
                is_image_based: false,
            },
            are_updates_known: installed.is_some(),
            removed_in_use: BTreeMap::new(),
            are_removed_packages_known: true,
            installed,
            restart: None,
        }
    }

    pub fn evaluate(self, earlier: &Findings) -> Evaluation {
        self.evaluate_at(earlier, NOW)
    }

    pub fn evaluate_at(self, earlier: &Findings, now: &str) -> Evaluation {
        self.step(earlier, now, |proof| News::Report(Some(proof)))
    }

    /// New data comes with this Inventory. It proves nothing, so the planted proof is not used.
    pub fn with_new_data(self, earlier: &Findings) -> Findings {
        self.step(earlier, NOW, |_| News::Data).findings
    }

    /// An evaluation used this report before, for example at a start of the Server.
    pub fn again(self, earlier: &Findings) -> Findings {
        self.step(earlier, NOW, |_| News::Report(None)).findings
    }

    fn step(self, earlier: &Findings, now: &str, news: fn(&Proof) -> News) -> Evaluation {
        let mut software = Self::software(Some(self.installed));
        software.are_updates_known &= !self.are_updates_unknown;
        software.removed_in_use = self.removed;
        software.are_removed_packages_known = !self.are_uses_unknown;
        assert_eq!(software.of_vendor().count(), self.answers.len());
        let answers = &self.answers;
        let news = news(&self.proof);
        evaluate(earlier, &software, answers, source_of, news, now)
    }

    /// As it was when Infra found its Findings first.
    pub fn before(self) -> Findings {
        self.evaluate_at(&Findings::new(), BEFORE).findings
    }
}

pub fn source_of(package: &Package) -> SourceInData {
    let name = package
        .source
        .replace("linux-signed", "linux")
        .replace("linux-meta", "linux");
    SourceInData {
        is_kernel: package.name.starts_with("linux-image-") || package.name == "kernel-core",
        name,
    }
}
