//! Tests of the logs with the lines of real systems.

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
const DNF: &str = "2026-12-31T02:27:30+0000 SUBDEBUG Upgrade: openssl-libs-1:3.5.10-1.el9_9.x86_64
2026-12-31T02:27:42+0000 SUBDEBUG Upgraded: openssl-libs-1:3.5.9-1.el9_9.x86_64
2026-12-31T04:27:43+0200 SUBDEBUG Upgraded: openssl-1:3.5.9-1.el9_9.x86_64
2026-12-31T02:50:00Z SUBDEBUG Downgraded: openssl-libs-1:3.5.10-1.el9_9.x86_64
2026-12-31T03:00:00+0000 SUBDEBUG Erase: zlib-1.2.11-40.el9.x86_64
2026-12-31T03:00:01+0000 INFO --- logging initialized ---
";

fn at(time: &str) -> i64 {
    time.parse::<Timestamp>().unwrap().as_second()
}

fn owner(name: &str, architecture: &str) -> Owner {
    Owner {
        name: name.to_owned(),
        architecture: architecture.to_owned(),
    }
}

#[test]
fn dpkg_writes_the_old_version_before_it_replaces_the_files() {
    let log = Log::of(PackageSystem::Dpkg, DPKG, &TimeZone::UTC);
    let version = |time, architecture| log.version_at(&owner("libssl3t64", architecture), at(time));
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
    let log = Log::of(PackageSystem::Dpkg, DPKG, &zone);
    let version = |time| log.version_at(&owner("libssl3t64", "amd64"), at(time));
    assert_eq!(version("2026-12-31T00:27:25Z"), Some("3.0.13-0ubuntu3"));
    assert_eq!(version("2026-12-31T02:27:25Z"), None);
}

#[test]
fn dnf_writes_the_old_version_after_it_replaced_the_files() {
    let log = Log::of(PackageSystem::Rpm, DNF, &TimeZone::UTC);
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

/// Each one as `name version`.
fn removed(log: &Log, time: &str, installed: &[Owner]) -> Vec<String> {
    let found = log.removed_at(at(time), |one| installed.contains(one));
    let mut found: Vec<_> = found
        .iter()
        .map(|(package, version)| format!("{} {version}", package.name))
        .collect();
    found.sort();
    found
}

#[test]
fn dpkg_writes_a_removal_before_the_files_go_away() {
    let text = "2026-12-31 05:00:00 remove early:amd64 1 <none>
2026-12-31 05:01:00 remove nginx:amd64 1.24-2 <none>
2026-12-31 05:01:00 remove libpcre:amd64 8 <none>
2026-12-31 05:01:06 remove late:amd64 3 <none>
2026-12-31 05:20:00 upgrade lib:amd64 1 2
2026-12-31 05:30:00 remove lib:amd64 2 <none>
";
    let log = Log::of(PackageSystem::Dpkg, text, &TimeZone::UTC);
    let removed = |time, installed: &[Owner]| removed(&log, time, installed);
    // Both were removed in that moment, and nobody knows which one had the file.
    let both = ["libpcre 8", "nginx 1.24-2"];
    assert_eq!(removed("2026-12-31T05:01:03Z", &[]), both);
    // The nearest one before, and the next one while the clocks can differ.
    let three = ["late 3", "libpcre 8", "nginx 1.24-2"];
    assert_eq!(removed("2026-12-31T05:01:05Z", &[]), three);
    assert_eq!(removed("2026-12-31T04:59:58Z", &[]), ["early 1"]);
    assert!(removed("2026-12-31T04:59:57Z", &[]).is_empty());
    // A package can stop its services first, but not for so long.
    assert_eq!(removed("2026-12-31T05:11:06Z", &[]), ["late 3"]);
    assert!(removed("2026-12-31T05:11:07Z", &[]).is_empty());
    // Somebody installed it again, so it has an owner of its own.
    let nginx = [owner("nginx", "amd64")];
    assert_eq!(removed("2026-12-31T05:01:03Z", &nginx), ["libpcre 8"]);
    // An update replaced the file, and later somebody removed the package.
    assert_eq!(removed("2026-12-31T05:20:01Z", &[]), ["lib 1"]);
}

#[test]
fn dnf_writes_a_removal_after_the_files_went_away() {
    let text = "2026-12-31T05:00:00+0000 SUBDEBUG Upgrade: new-2-1.el9.x86_64
2026-12-31T05:00:01+0000 SUBDEBUG Obsoleted: old-1:1-1.el9.x86_64
2026-12-31T05:00:06+0000 SUBDEBUG Erase: nginx-core-1.20-1.el9.x86_64
";
    let log = Log::of(PackageSystem::Rpm, text, &TimeZone::UTC);
    let removed = |time| removed(&log, time, &[]);
    assert_eq!(removed("2026-12-31T05:00:00Z"), ["old 1:1-1.el9"]);
    let nginx = ["nginx-core 1.20-1.el9"];
    assert_eq!(removed("2026-12-31T05:00:04Z"), nginx);
    assert_eq!(removed("2026-12-31T05:00:08Z"), nginx);
    assert!(removed("2026-12-31T05:00:09Z").is_empty());
}
