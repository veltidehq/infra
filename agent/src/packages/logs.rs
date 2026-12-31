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
    name: String,
    architecture: String,
    old_version: String,
}

pub struct Log {
    system: PackageSystem,
    entries: Vec<Entry>,
}

impl Log {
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
        let own = self
            .entries
            .iter()
            .filter(|one| one.name == owner.name && one.architecture == owner.architecture);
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
        name: name.to_owned(),
        architecture: architecture.to_owned(),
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
        name: rest[..place].to_owned(),
        architecture: architecture.to_owned(),
        old_version: rest[place + 1..].to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DPKG: &str = "2026-12-31 02:27:20 startup archives unpack
2026-12-31 02:27:22 upgrade libssl3t64:amd64 3.0.13-0ubuntu3 3.0.13-0ubuntu3.18
2026-12-31 02:27:22 status half-configured libssl3t64:amd64 3.0.13-0ubuntu3
2026-12-31 02:27:23 upgrade libssl3t64:i386 3.0.13-0ubuntu2 3.0.13-0ubuntu3.18
2026-12-31 02:40:00 upgrade libssl3t64:amd64 3.0.13-0ubuntu3.18 3.0.13-0ubuntu3.19
2026-12-31 05:00:00 remove tool:all 1:2-3 <none>
2026-12-31 05:01:00 install tool:all <none> 1:2-4
no line of a log
";
    const DNF: &str =
        "2026-12-31T02:27:30+0000 SUBDEBUG Upgrade: openssl-libs-1:3.5.10-1.el9_9.x86_64
2026-12-31T02:27:42+0000 SUBDEBUG Upgraded: openssl-libs-1:3.5.9-1.el9_9.x86_64
2026-12-31T04:27:43+0200 SUBDEBUG Upgraded: openssl-1:3.5.9-1.el9_9.x86_64
2026-12-31T02:50:00Z SUBDEBUG Downgraded: openssl-libs-1:3.5.10-1.el9_9.x86_64
2026-12-31T03:00:00+0000 SUBDEBUG Erase: zlib-1.2.11-40.el9.x86_64
2026-12-31T03:00:01+0000 INFO --- logging initialized ---
";

    fn at(time: &str) -> i64 {
        time.parse::<Timestamp>().unwrap().as_second()
    }

    fn log(system: PackageSystem, text: &str, zone: &TimeZone) -> Log {
        let mut log = Log {
            system,
            entries: Vec::new(),
        };
        log.add(text, zone);
        log
    }

    fn owner(name: &str, architecture: &str) -> Owner {
        Owner {
            name: name.to_owned(),
            architecture: architecture.to_owned(),
        }
    }

    #[test]
    fn dpkg_writes_the_old_version_before_it_replaces_the_files() {
        let log = log(PackageSystem::Dpkg, DPKG, &TimeZone::UTC);
        let version =
            |time, architecture| log.version_at(&owner("libssl3t64", architecture), at(time));
        let first = Some("3.0.13-0ubuntu3");
        assert_eq!(version("2026-12-31T02:27:25Z", "amd64"), first);
        assert_eq!(version("2026-12-31T02:27:20Z", "amd64"), first, "clocks");
        assert_eq!(version("2026-12-31T02:27:19Z", "amd64"), None);
        let of_i386 = version("2026-12-31T02:27:25Z", "i386");
        assert_eq!(of_i386, Some("3.0.13-0ubuntu2"));
        let second = Some("3.0.13-0ubuntu3.18");
        assert_eq!(version("2026-12-31T02:40:03Z", "amd64"), second);
        // Nobody wrote the last replacement into this log.
        assert_eq!(version("2026-12-31T03:40:00Z", "amd64"), second);
        assert_eq!(version("2026-12-31T03:40:01Z", "amd64"), None);
        let removed = log.version_at(&owner("tool", "all"), at("2026-12-31T05:01:01Z"));
        assert_eq!(removed, Some("1:2-3"));
        let other = log.version_at(&owner("bash", "amd64"), at("2026-12-31T02:27:25Z"));
        assert_eq!(other, None);
    }

    #[test]
    fn the_times_of_dpkg_are_in_the_zone_of_the_machine() {
        let zone = TimeZone::fixed(jiff::tz::offset(2));
        let log = log(PackageSystem::Dpkg, DPKG, &zone);
        let version = |time| log.version_at(&owner("libssl3t64", "amd64"), at(time));
        assert_eq!(version("2026-12-31T00:27:25Z"), Some("3.0.13-0ubuntu3"));
        assert_eq!(version("2026-12-31T02:27:25Z"), None);
    }

    #[test]
    fn dnf_writes_the_old_version_after_it_replaced_the_files() {
        let log = log(PackageSystem::Rpm, DNF, &TimeZone::UTC);
        let version = |name, time| log.version_at(&owner(name, "x86_64"), at(time));
        let first = Some("1:3.5.9-1.el9_9");
        assert_eq!(version("openssl-libs", "2026-12-31T02:27:30Z"), first);
        assert_eq!(version("openssl-libs", "2026-12-31T02:27:44Z"), first);
        let second = Some("1:3.5.10-1.el9_9");
        assert_eq!(version("openssl-libs", "2026-12-31T02:27:45Z"), second);
        assert_eq!(version("openssl-libs", "2026-12-31T02:50:03Z"), None);
        assert_eq!(version("openssl-libs", "2026-12-31T01:27:41Z"), None);
        // The name of one package is the start of the other one, and the time has another zone.
        assert_eq!(version("openssl", "2026-12-31T02:27:30Z"), first);
        let removed = version("zlib", "2026-12-31T02:59:00Z");
        assert_eq!(removed, Some("1.2.11-40.el9"));
    }

    #[test]
    fn the_older_files_of_a_log_count_too() {
        let folder = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        fs::create_dir(&folder).unwrap();
        let own = [
            "dnf.rpm.log",
            "dnf.rpm.log-20261212",
            "dnf.rpm.log.1",
            "dnf.rpm.log.2.gz",
        ];
        for name in own.iter().chain(&["dnf.log", "dnf.rpm.logs", "dpkg.log"]) {
            fs::write(folder.join(name), "").unwrap();
        }
        std::os::unix::fs::symlink("/dev/zero", folder.join("dnf.rpm.log.3")).unwrap();
        let mut found = files_of(&folder, DNF_LOG);
        found.sort();
        let expected = own.map(|name| folder.join(name).to_string_lossy().into_owned());
        assert_eq!(found, expected);
        assert!(files_of(&folder.join("no-folder"), DNF_LOG).is_empty());
        fs::remove_dir_all(&folder).unwrap();
    }
}
