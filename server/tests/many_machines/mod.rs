//! 1,000 made-up Machines with real packages: several patch levels and kernels of four releases, and the same ones each time.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

/// The share of the Machines, their release, the origin of their packages, and the list that `make.py` made.
const SYSTEMS: [(usize, [&str; 2], &str, &str); 4] = [
    (
        40,
        ["ubuntu", "24.04"],
        "Ubuntu",
        include_str!("ubuntu-24.04.tsv"),
    ),
    (
        20,
        ["debian", "13"],
        "Debian",
        include_str!("debian-13.tsv"),
    ),
    (
        25,
        ["rocky", "9.9"],
        "Rocky Enterprise Software Foundation",
        include_str!("rocky-9.9.tsv"),
    ),
    (
        15,
        ["amzn", "2023"],
        "Amazon Linux",
        include_str!("amzn-2023.tsv"),
    ),
];
const PATCH_LEVELS: usize = 6;

#[derive(Clone, Copy)]
struct Package<'a> {
    name: &'a str,
    architecture: &'a str,
    version: &'a str,
    source: &'a str,
    source_version: &'a str,
}

/// The packages of one release, each with its versions from the lowest one on.
struct System {
    release: [&'static str; 2],
    origin: &'static str,
    versions: Vec<Vec<Package<'static>>>,
    /// All packages of each kernel, the lowest version first.
    kernels: Vec<Vec<Package<'static>>>,
}

/// Always the same numbers, so that two measurements have the same Machines.
struct Numbers(u64);

impl Numbers {
    /// A number below `limit`.
    fn next(&mut self, limit: usize) -> usize {
        // The step of the generator MMIX. Its low bits are not random, so only the high ones count.
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap_or_default() % limit
    }
}

impl<'a> Package<'a> {
    fn read(line: &'a str) -> Option<Self> {
        let columns: Vec<_> = line.split('\t').collect();
        let [name, architecture, version, source, source_version] = columns[..] else {
            return None;
        };
        let without_epoch = version.split_once(':').map_or(version, |(_, rest)| rest);
        let or = |text, same| if text == "=" { same } else { text };
        Some(Self {
            name,
            architecture,
            version,
            source: or(source, name),
            source_version: or(source_version, without_epoch),
        })
    }

    /// As `make.py` knows it. The list has all of them first.
    fn is_kernel(&self) -> bool {
        let of_deb = ["linux-image-", "linux-modules-"];
        self.source == "kernel" || of_deb.iter().any(|start| self.name.starts_with(start))
    }

    fn installed(&self, origin: &str) -> Value {
        json!({
            "name": self.name, "version": self.version, "architecture": self.architecture, "source": self.source,
            "source_version": self.source_version, "module_stream": null, "origins": [origin], "other_origins": [],
            "newer_origins": [], "is_held": false,
        })
    }

    fn update(&self, origin: &str) -> Value {
        json!({
            "name": self.name, "version": self.version, "architecture": self.architecture, "source": self.source,
            "source_version": self.source_version, "origins": [origin],
        })
    }
}

impl System {
    fn read(release: [&'static str; 2], origin: &'static str, list: &'static str) -> Self {
        let packages = list.lines().filter_map(Package::read);
        let (kernels, others): (Vec<_>, Vec<_>) = packages.partition(Package::is_kernel);
        let mut versions: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for package in others {
            let of_package = (package.name, package.architecture);
            versions.entry(of_package).or_default().push(package);
        }
        let of_one_kernel = kernels.chunk_by(|one, next| one.version == next.version);
        Self {
            release,
            origin,
            versions: versions.into_values().collect(),
            kernels: of_one_kernel.map(<[_]>::to_vec).collect(),
        }
    }

    /// One Machine: most packages have its patch level, and it has the two kernels of this level.
    fn machine(&self, numbers: &mut Numbers) -> Value {
        let level = numbers.next(PATCH_LEVELS);
        let at = |level: usize, all: usize| level * (all - 1) / (PATCH_LEVELS - 1);
        let (mut installed, mut updates) = (Vec::new(), Vec::new());
        for versions in &self.versions {
            if numbers.next(100) >= 85 {
                continue;
            }
            let own = if numbers.next(100) < 5 {
                numbers.next(PATCH_LEVELS)
            } else {
                level
            };
            let place = at(own, versions.len());
            installed.push(versions[place].installed(self.origin));
            updates.extend(
                versions[place + 1..]
                    .last()
                    .map(|one| one.update(self.origin)),
            );
        }
        let place = at(level, self.kernels.len());
        for kernel in &self.kernels[place.saturating_sub(1)..=place] {
            installed.extend(kernel.iter().map(|one| one.installed(self.origin)));
        }
        let newest = self
            .kernels
            .last()
            .filter(|_| place + 1 < self.kernels.len());
        // A kernel of a `deb` has its version in its name, so it is another package and no update.
        let newest = newest
            .into_iter()
            .flatten()
            .filter(|one| one.source == "kernel");
        updates.extend(newest.map(|one| one.update(self.origin)));
        super::vulnerability_data::reported::facts(self.release, &installed, &updates)
    }
}

/// The Inventories of so many Machines.
pub fn inventories(number: usize) -> Vec<Value> {
    let systems =
        SYSTEMS.map(|(share, release, origin, list)| (share, System::read(release, origin, list)));
    let mut numbers = Numbers(22);
    let machine = |place: usize| {
        // Mixed, so that the Machines of one release do not come together.
        let mut place = place * 37 % 100;
        let system = systems.iter().find(|(share, _)| {
            let is_here = place < *share;
            place = place.saturating_sub(*share);
            is_here
        });
        system.map(|(_, system)| system.machine(&mut numbers))
    };
    (0..number).filter_map(machine).collect()
}

/// Each different package in these Inventories, installed or offered: its release and all that Infra compares.
pub fn different(inventories: &[Value]) -> BTreeSet<String> {
    let parts = [
        "name",
        "version",
        "architecture",
        "source",
        "source_version",
    ];
    let packages = inventories.iter().flat_map(|facts| {
        let lists = ["packages", "updates"].map(|part| facts[part]["value"].as_array());
        let all = lists.into_iter().flatten().flatten();
        all.map(|one| {
            format!(
                "{} {:?}",
                facts["system"]["id"],
                parts.map(|part| &one[part])
            )
        })
    });
    packages.collect()
}
