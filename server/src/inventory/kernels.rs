//! Which installed kernels count: the one that runs and the one of the next start. And whether the Machine needs a reboot for it.
//! Only this file decides it, from the names and the versions that an Agent observed.

use std::collections::BTreeMap;

use infra_protocol::{Facts, Package, System};

use super::restart::Restart;

/// The words that the name of an `rpm` with a part of a kernel can have after `kernel`.
/// NOTE: the packages of the tools and the headers have only one version at a time, so their words are not here.
const RPM_WORDS: [&str; 21] = [
    "core",
    "modules",
    "extra",
    "internal",
    "partner",
    "devel",
    "matched",
    "uek",
    "rt",
    "64k",
    "debug",
    "uki",
    "virt",
    "addons",
    "kvm",
    "container",
    "deprecated",
    "desktop",
    "netfilter",
    "usb",
    "wireless",
];
/// The ones of them that the package with the kernel itself can have.
const RPM_IMAGE_WORDS: [&str; 5] = ["core", "uek", "rt", "64k", "debug"];
const DEB_IMAGE: &str = "linux-image-";

/// What a package of a kernel is on its Machine. When it can be several, the first one counts.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Kernel {
    /// The next start uses it. Perhaps it also runs now.
    Next,
    /// It runs, and nobody knows the one of the next start.
    Running,
    /// It runs, and the next start uses another installed one.
    Old,
    /// Another installed one, while nobody knows the one of the next start.
    Candidate,
    /// It only lies on the disk, or it is a metapackage, which brings no kernel of its own.
    Unused,
}

/// A running kernel whose version is not installed any more.
#[derive(Debug, Eq, PartialEq)]
pub struct Replaced {
    /// The place of the installed package that has its place now.
    pub by: usize,
    /// `None` when nobody knows it.
    pub version: Option<String>,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Kernels {
    /// One for each package, in the same order. `None` for a package that counts as each other one.
    pub of_packages: Vec<Option<Kernel>>,
    pub replaced: Option<Replaced>,
    /// The reboot that ends the running kernel.
    pub restart: Option<Restart>,
    /// The names of the installed kernels that do not count.
    pub others: Vec<String>,
}

/// What the name of a package says about a kernel.
enum Part {
    /// The kernel itself, with its name as `uname -r` has it, without a flavour after a `+` of an `rpm`.
    Image(String),
    /// It belongs to the kernel with the same version.
    Other,
    Metapackage,
}

pub fn kernels(facts: &Facts) -> Kernels {
    let packages = facts.packages.known().map_or(&[][..], Vec::as_slice);
    let is_deb = has_debs(&facts.system);
    let name_of = |kernel: &str| {
        let name = if is_deb { None } else { kernel.split_once('+') };
        name.map_or(kernel, |(name, _)| name).to_owned()
    };
    let running = name_of(&facts.running_kernel);
    let next = facts.next_kernel.known();
    let is_other_next = next.is_some_and(|next| *next != facts.running_kernel);
    let part_of = |package: &Package| {
        if is_deb {
            part_of_deb(&package.name, &package.source)
        } else {
            part_of_rpm(&package.name, &package.version, &package.architecture)
        }
    };
    let parts: Vec<_> = packages.iter().map(part_of).collect();
    let place_of = |name: &str| {
        let is_it = |part: &Option<Part>| matches!(part, Some(Part::Image(own)) if own == name);
        parts.iter().position(is_it)
    };
    let running_place = place_of(&running);
    let next_place = next.and_then(|next| place_of(&name_of(next)));
    if running_place.is_none() && next_place.is_none() {
        // A container, or a kernel of the owner: nobody knows which installed one matters.
        return Kernels {
            of_packages: vec![None; packages.len()],
            restart: is_other_next.then(Restart::of_kernel),
            ..Kernels::default()
        };
    }

    let next_name = next_place.and(next).map(|next| name_of(next));
    let of_image = |name: &String| match &next_name {
        Some(next) if next == name => Kernel::Next,
        Some(_) if *name == running => Kernel::Old,
        Some(_) => Kernel::Unused,
        None if *name != running && next.is_none() => Kernel::Candidate,
        None if *name != running => Kernel::Unused,
        // The next start uses one that is no package, so nothing better is known than the running one.
        None if next.is_some() => Kernel::Next,
        None => Kernel::Running,
    };
    let mut of_versions: BTreeMap<&str, Kernel> = BTreeMap::new();
    for (part, package) in parts.iter().zip(packages) {
        if let Some(Part::Image(name)) = part {
            let kernel = of_image(name);
            let known = of_versions.entry(&package.version).or_insert(kernel);
            *known = kernel.min(*known);
        }
    }
    let of_version = |version: &str| {
        let same = of_versions.iter().filter(|(own, _)| is_same(own, version));
        same.map(|(_, kernel)| *kernel).min()
    };
    let of_package = |(part, package): (&Option<Part>, &Package)| {
        Some(match part.as_ref()? {
            Part::Image(name) => of_image(name),
            Part::Other => of_version(&package.version).unwrap_or(Kernel::Unused),
            Part::Metapackage => Kernel::Unused,
        })
    };
    let of_packages: Vec<_> = parts.iter().zip(packages).map(of_package).collect();

    let said = facts.running_kernel_version.as_ref();
    let replaced = match (running_place, next_place) {
        // Another build with the same name took its place.
        (Some(place), _) => said
            .filter(|_| is_deb)
            .filter(|said| !is_same_build(&packages[place].version, said))
            .map(|said| Replaced {
                by: place,
                version: Some(said.clone()),
            }),
        (None, place) => place.map(|by| {
            let version = if is_deb {
                said.cloned()
            } else {
                version_in_name(&running, &packages[by])
            };
            // Another series can come from another source, and a match with the source of this package would be wrong.
            let is_known = |version: &String| series(version) == series(&packages[by].version);
            Replaced {
                by,
                version: version.filter(is_known),
            }
        }),
    };
    let mut others: Vec<String> = Vec::new();
    for (part, kernel) in parts.into_iter().zip(&of_packages) {
        if let (Some(Part::Image(name)), Some(Kernel::Candidate | Kernel::Unused)) = (part, kernel)
            && !others.contains(&name)
        {
            others.push(name);
        }
    }
    Kernels {
        restart: (is_other_next || replaced.is_some()).then(Restart::of_kernel),
        of_packages,
        replaced,
        others,
    }
}

fn has_debs(system: &System) -> bool {
    ["ubuntu", "debian"].contains(&system.id.as_str())
}

/// Whether a package that is not installed any more was a part of a kernel. `source` is the one in the data of the vendor.
pub fn was_kernel(system: &System, package: &str, source: &str) -> bool {
    let part = if has_debs(system) {
        part_of_deb(package, source)
    } else {
        part_of_rpm(package, "", "")
    };
    part.is_some()
}

fn starts_with_digit(text: &str) -> bool {
    text.starts_with(|sign: char| sign.is_ascii_digit())
}

fn part_of_deb(package: &str, source: &str) -> Option<Part> {
    let is_image = package.strip_prefix(DEB_IMAGE);
    if source.starts_with("linux-meta") {
        return Some(Part::Metapackage);
    }
    if let Some(name) = is_image {
        let name = name.strip_prefix("unsigned-").unwrap_or(name);
        let name = name.strip_suffix("-unsigned").unwrap_or(name);
        // The symbols for a debugger, which nobody can start.
        let has_only_symbols = ["-dbg", "-dbgsym"].iter().any(|end| name.ends_with(end));
        return Some(match starts_with_digit(name) {
            true if has_only_symbols => Part::Other,
            true => Part::Image(name.to_owned()),
            false => Part::Metapackage,
        });
    }
    let is_part = source.starts_with("linux") && package.split('-').any(starts_with_digit);
    is_part.then_some(Part::Other)
}

/// Also `kernel6.12` of Amazon Linux.
fn part_of_rpm(package: &str, version: &str, architecture: &str) -> Option<Part> {
    let rest = package.strip_prefix("kernel")?;
    let rest = rest.trim_start_matches(|sign: char| sign.is_ascii_digit() || sign == '.');
    let mut words = rest.split('-');
    if words.next() != Some("") {
        return None;
    }
    let words: Vec<_> = words.collect();
    if words.iter().all(|word| RPM_IMAGE_WORDS.contains(word)) {
        let version = without_epoch(version);
        return Some(Part::Image(format!("{version}.{architecture}")));
    }
    let is_part = words.iter().all(|word| RPM_WORDS.contains(word));
    is_part.then_some(Part::Other)
}

/// The version of an `rpm` in the name of its kernel, with the epoch of the package that has its place now.
fn version_in_name(kernel: &str, now: &Package) -> Option<String> {
    let version = kernel.strip_suffix(&now.architecture)?.strip_suffix('.')?;
    let epoch = now.version.split_once(':').map(|(epoch, _)| epoch);
    Some(epoch.map_or_else(|| version.to_owned(), |epoch| format!("{epoch}:{version}")))
}

/// For example `6` and `12` of `1:6.12.55-74.amzn2023`.
fn series(version: &str) -> Vec<&str> {
    let is_sign = |sign: char| !sign.is_ascii_digit();
    without_epoch(version).split(is_sign).take(2).collect()
}

pub fn without_epoch(version: &str) -> &str {
    version.split_once(':').map_or(version, |(_, rest)| rest)
}

/// What the longer one of two versions has more. `None` when they are different.
fn more_of<'a>(one: &'a str, other: &'a str) -> Option<&'a str> {
    one.strip_prefix(other).or_else(|| other.strip_prefix(one))
}

/// Whether two packages belong to one kernel. Its signed image or a driver can have only `+<something>` more.
fn is_same(one: &str, other: &str) -> bool {
    more_of(one, other).is_some_and(|more| more.is_empty() || more.starts_with('+'))
}

/// NOTE: `+1` is the same kernel with another signature, and `+deb12u1` is another one.
fn is_same_build(one: &str, other: &str) -> bool {
    more_of(one, other).is_some_and(|more| {
        let number = more.strip_prefix('+');
        more.is_empty() || number.is_some_and(starts_with_digit)
    })
}

#[cfg(test)]
mod tests;
