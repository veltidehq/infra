//! The old versions in the log of the package system: `dpkg.log` or `dnf.rpm.log`, also the older files of each one.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;

use super::PackageSystem;
use super::owners::Owner;
use crate::program::read_from;

const FOLDER: &str = "/var/log";
const DPKG_LOG: &str = "dpkg.log";
const DNF_LOG: &str = "dnf.rpm.log";
/// In bytes, as for a program. Others than root can write to the folder of the logs on Ubuntu.
const LONGEST_FILE: u64 = 32 * 1024 * 1024;
const GZIP: &str = "/usr/bin/gzip";
/// In seconds. The clock of a file and the one of a program can differ.
const TOLERANCE: i64 = 2;
/// In seconds. NOTE: without it, an update that no log has would get the version of another one.
const LONGEST_UPDATE: i64 = 60 * 60;
/// In seconds, between the entry of a removal and the end of its files, because a package can first stop its services.
const LONGEST_REMOVAL: i64 = 10 * 60;
/// What `dnf` calls a package that a transaction takes away.
const TAKEN_AWAY: [&str; 5] = [
    "Upgraded:",
    "Downgraded:",
    "Reinstalled:",
    "Obsoleted:",
    "Erase:",
];

/// An update or a removal of a package.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Entry {
    /// In seconds since 1970.
    at: i64,
    package: Owner,
    old_version: String,
}

pub struct Log {
    system: PackageSystem,
    entries: Vec<Entry>,
}

impl Log {
    #[cfg(test)]
    pub fn of(system: PackageSystem, text: &str, zone: &TimeZone) -> Self {
        let mut log = Self {
            system,
            entries: Vec::new(),
        };
        log.add(text, zone);
        log
    }

    /// NOTE: a file that nobody can read only makes a version unknown.
    pub async fn read(system: PackageSystem) -> Self {
        let name = match system {
            PackageSystem::Dpkg => DPKG_LOG,
            PackageSystem::Rpm => DNF_LOG,
        };
        let mut log = Self {
            system,
            entries: Vec::new(),
        };
        for file in files_of(Path::new(FOLDER), name) {
            let text = if file.ends_with(".gz") {
                read_from(GZIP, &["-dc", &file]).await.unwrap_or_default()
            } else {
                text_of(&file)
            };
            log.add(&text, &TimeZone::system());
        }
        log
    }

    fn add(&mut self, text: &str, zone: &TimeZone) {
        let entry = |line| match self.system {
            PackageSystem::Dpkg => in_dpkg_log(line, zone),
            PackageSystem::Rpm => in_dnf_log(line),
        };
        let entries: Vec<_> = text.lines().filter_map(entry).collect();
        self.entries.extend(entries);
    }

    /// The version whose file went away at this time. `dpkg` writes its log before it changes the files, and `dnf` after it.
    pub fn version_at(&self, owner: &Owner, replaced_at: i64) -> Option<&str> {
        let own = self.entries.iter().filter(|one| one.package == *owner);
        let entry = match self.system {
            PackageSystem::Dpkg => own
                .filter(|one| one.at <= replaced_at + TOLERANCE)
                .max_by_key(|one| one.at),
            PackageSystem::Rpm => own
                .filter(|one| one.at >= replaced_at - TOLERANCE)
                .min_by_key(|one| one.at),
        };
        entry
            .filter(|one| one.at.abs_diff(replaced_at) <= LONGEST_UPDATE.unsigned_abs())
            .map(|one| one.old_version.as_str())
    }

    /// The packages that are not there any more and whose files went away at this time, with their versions. The log names no file, so
    /// these are the nearest removal and each other one in the same moment.
    pub fn removed_at(
        &self,
        replaced_at: i64,
        is_installed: impl Fn(&Owner) -> bool,
    ) -> Vec<(&Owner, &str)> {
        // How long the entry was there before the end of the file. For `dnf`, how long after it.
        let distance = |one: &Entry| match self.system {
            PackageSystem::Dpkg => replaced_at - one.at,
            PackageSystem::Rpm => one.at - replaced_at,
        };
        let entries = self.entries.iter();
        let near = entries.filter(|one| (-TOLERANCE..=LONGEST_REMOVAL).contains(&distance(one)));
        let gone: Vec<_> = near.filter(|one| !is_installed(&one.package)).collect();
        let distances = gone.iter().map(|one| distance(one));
        let nearest = distances.filter(|distance| *distance >= 0).min();
        let is_it = |one: &&Entry| distance(one) <= TOLERANCE || Some(distance(one)) == nearest;
        let own = gone.into_iter().filter(is_it);
        own.map(|one| (&one.package, one.old_version.as_str()))
            .collect()
    }
}

fn text_of(file: &str) -> String {
    let mut content = Vec::new();
    // A part that is readable is better than nothing.
    let _ = File::open(file).and_then(|file| file.take(LONGEST_FILE).read_to_end(&mut content));
    String::from_utf8_lossy(&content).into_owned()
}

/// The log and its older files, for example `dpkg.log.2.gz` and `dnf.rpm.log-20261212`.
fn files_of(folder: &Path, name: &str) -> Vec<String> {
    let is_own = |file: &str| {
        let rest = file.strip_prefix(name);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '-']))
    };
    let files = fs::read_dir(folder).into_iter().flatten().flatten();
    // A link could name a device without an end.
    let files = files.filter(|file| file.file_type().is_ok_and(|kind| kind.is_file()));
    let files = files.filter_map(|file| file.file_name().into_string().ok());
    let own = files.filter(|file| is_own(file));
    own.map(|file| folder.join(file).to_string_lossy().into_owned())
        .collect()
}

/// `2026-12-31 02:27:22 upgrade libssl3t64:amd64 3.0.13-0ubuntu3 3.0.13-0ubuntu3.18`, in the time zone of the Machine.
fn in_dpkg_log(line: &str, zone: &TimeZone) -> Option<Entry> {
    let mut words = line.split(' ');
    let (day, time) = (words.next()?, words.next()?);
    if !["upgrade", "remove"].contains(&words.next()?) {
        return None;
    }
    let (name, architecture) = words.next()?.split_once(':')?;
    let at: DateTime = format!("{day}T{time}").parse().ok()?;
    Some(Entry {
        at: at.to_zoned(zone.clone()).ok()?.timestamp().as_second(),
        package: Owner {
            name: name.to_owned(),
            architecture: architecture.to_owned(),
        },
        old_version: words.next()?.to_owned(),
    })
}

/// `2026-12-31T02:27:42+0000 SUBDEBUG Upgraded: openssl-libs-1:3.5.9-1.el9_9.x86_64`, whose version has no epoch 0.
fn in_dnf_log(line: &str) -> Option<Entry> {
    let mut words = line.split(' ');
    let time = words.next()?;
    let word = words.nth(1)?;
    let package = words.next()?;
    if !TAKEN_AWAY.contains(&word) {
        return None;
    }
    let (rest, architecture) = package.rsplit_once('.')?;
    let mut places = rest.rmatch_indices('-');
    let (place, _) = places.nth(1)?;
    Some(Entry {
        at: time.parse::<Timestamp>().ok()?.as_second(),
        package: Owner {
            name: rest[..place].to_owned(),
            architecture: architecture.to_owned(),
        },
        old_version: rest[place + 1..].to_owned(),
    })
}

#[cfg(test)]
mod tests;
