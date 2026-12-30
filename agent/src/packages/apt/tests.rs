//! Tests with the output of the real programs of Ubuntu 26.04, with other names. The tests in containers run them.

use std::fs::File;
use std::time::Duration;

use infra_protocol::Update;

use super::offered::Offered;
use super::*;

const SOURCES: &str = "Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 https://user:do-not-send-me@packages.example/apt stable/main amd64 Packages
     release o=Example Ltd,a=stable,n=stable,l=Example,c=main,b=amd64
     origin packages.example
 500 file:/repo ./ Packages
     release c=
 500 http://archive.ubuntu.com/ubuntu resolute-updates/main i386 Packages
     release v=26.04,o=Ubuntu,a=resolute-updates,n=resolute,l=Ubuntu,c=main,b=i386
     origin archive.ubuntu.com
 500 http://archive.ubuntu.com/ubuntu resolute-updates/main amd64 Packages
     release v=26.04,o=Ubuntu,a=resolute-updates,n=resolute,l=Ubuntu,c=main,b=amd64
     origin archive.ubuntu.com
 500 http://archive.ubuntu.com/ubuntu resolute/main amd64 Packages
     release v=26.04,o=Ubuntu,a=resolute,n=resolute,l=Ubuntu,c=main,b=amd64
     origin archive.ubuntu.com
Pinned packages:
     pinned -> 1.0 with priority 1001
";

const TABLES: &str = "dpkg:
  Installed: 1.23
  Candidate: 1.23
  Version table:
 *** 1.23 500
        500 http://archive.ubuntu.com/ubuntu resolute/main amd64 Packages
        100 /var/lib/dpkg/status
linux-image:
  Installed: 7.0.0-48.48
  Candidate: 7.0.0-56.56
  Version table:
     7.0.0-56.56 500 (phased 20%)
        500 http://archive.ubuntu.com/ubuntu resolute-updates/main amd64 Packages
 *** 7.0.0-48.48 100
        100 /var/lib/dpkg/status
     7.0.0-14.14 500
        500 http://archive.ubuntu.com/ubuntu resolute/main amd64 Packages
libc6:
  Installed: 2.43-2
  Candidate: 2.43-2
  Version table:
 *** 2.43-2 500
        500 http://archive.ubuntu.com/ubuntu resolute/main amd64 Packages
        100 /var/lib/dpkg/status
libc6:i386:
  Installed: 2.43-1
  Candidate: 2.43-2
  Version table:
     2.43-2 500
        500 http://archive.ubuntu.com/ubuntu resolute-updates/main i386 Packages
 *** 2.43-1 100
        100 /var/lib/dpkg/status
pinned:
  Installed: 2.0
  Candidate: 1.0
  Package pin: 1.0
  Version table:
 *** 2.0 100
        100 /var/lib/dpkg/status
     1.0 1001
       1001 https://user:do-not-send-me@packages.example/apt stable/main amd64 Packages
         -1 file:/repo ./ Packages
local:
  Installed: 1:0.1~a
  Candidate: 1:0.1~a
  Version table:
 *** 1:0.1~a 100
        100 /var/lib/dpkg/status
docs:
  Installed: 3
  Candidate: 4
  Version table:
     4 500
        500 https://user:do-not-send-me@packages.example/apt stable/main amd64 Packages
 *** 3 500
        500 file:/repo ./ Packages
        500 https://user:do-not-send-me@packages.example/apt stable/main amd64 Packages
        100 /var/lib/dpkg/status
";

const INSTALLED: &str = "install\tinstalled\tdpkg\t1.23\tamd64\tdpkg\t1.23
hold\tinstalled\tlinux-image\t7.0.0-48.48\tamd64\tlinux-meta\t7.0.0-48.48
install\tinstalled\tlibc6\t2.43-2\tamd64\tglibc\t2.43-2
install\tinstalled\tlibc6\t2.43-1\ti386\tglibc\t2.43-1
install\thalf-configured\tpinned\t2.0\tamd64\tpinned\t2.0
deinstall\tconfig-files\tgone\t1.0\tamd64\tgone\t1.0
unknown\tnot-installed\tnever\t\t\tnever\t
install\tinstalled\tlocal\t1:0.1~a\tamd64\tlocal\t1:0.1~a
install\tinstalled\tdocs\t3\tall\tdocs-source\t2.9-1
";

/// As `apt-cache show` prints the offered versions, without most of the fields.
const SHOWN: &str = "Package: linux-image
Architecture: amd64
Version: 7.0.0-56.56
Source: linux-meta
Description-en: an image
 .
 Source: no field

Package: libc6
Architecture: i386
Version: 2.43-2
Multi-Arch: same
Source: glibc (2.43-2ubuntu1)

Package: docs
Architecture: all
Version: 4
";

fn all() -> (Vec<Package>, Vec<Update>) {
    let sources = read_sources(SOURCES);
    let known = read_versions(TABLES, &sources);
    let installed = read_installed(INSTALLED);
    let updates = updates(&offered(&installed, &known), &read_shown(SHOWN));
    (packages(&installed, &known), updates)
}

#[test]
fn each_installed_package_has_its_origins() {
    let (packages, _) = all();
    let found: Vec<_> = packages
        .iter()
        .map(|one| {
            let names = [&one.name, &one.version, &one.architecture, &one.source];
            let origins = [&one.origins, &one.other_origins].map(|origins| origins.join("|"));
            let [own, other] = origins;
            (names.map(String::as_str).join(" "), own, other)
        })
        .collect();
    let expected = [
        ("dpkg 1.23 amd64 dpkg", "Ubuntu", ""),
        // A newer version took the place of this one, so nobody offers it any more.
        ("linux-image 7.0.0-48.48 amd64 linux-meta", "", "Ubuntu"),
        ("libc6 2.43-2 amd64 glibc", "Ubuntu", ""),
        ("libc6 2.43-1 i386 glibc", "", "Ubuntu"),
        // A source without a name for its origin is there too.
        ("pinned 2.0 amd64 pinned", "", "|Example Ltd"),
        ("local 1:0.1~a amd64 local", "", ""),
        ("docs 3 all docs-source", "|Example Ltd", "Example Ltd"),
    ];
    let expected = expected.map(|(names, own, other)| (names.into(), own.into(), other.into()));
    assert_eq!(found, expected);
    assert_eq!(packages[4].other_origins, ["", "Example Ltd"]);
    // An older version of somebody says nothing about the installed one, so it does not count as newer.
    let newer = packages.iter().filter(|one| !one.newer_origins.is_empty());
    let newer: Vec<_> = newer
        .map(|one| (one.name.as_str(), one.newer_origins.join("|")))
        .collect();
    let expected = [
        ("linux-image", "Ubuntu"),
        ("libc6", "Ubuntu"),
        ("docs", "Example Ltd"),
    ];
    assert_eq!(newer, expected.map(|(name, newer)| (name, newer.into())));
    assert_eq!(packages[6].source, "docs-source");
    assert_eq!(packages[6].source_version, "2.9-1");
    let held: Vec<_> = packages.iter().filter(|one| one.is_held).collect();
    assert!(held.len() == 1 && held[0].name == "linux-image", "{held:?}");
}

#[test]
fn an_update_is_a_candidate_above_the_installed_version() {
    let (_, updates) = all();
    let found = updates.iter();
    let found: Vec<_> = found
        .map(|one| {
            let source = [&*one.source, &one.source_version, &one.origins.join("|")].join(" ");
            ([&*one.name, &one.architecture, &one.version], source)
        })
        .collect();
    // Also the one of a held package. A pin to an older version is no update.
    let expected = [
        (
            ["linux-image", "amd64", "7.0.0-56.56"],
            "linux-meta 7.0.0-56.56 Ubuntu",
        ),
        (["libc6", "i386", "2.43-2"], "glibc 2.43-2ubuntu1 Ubuntu"),
        (["docs", "all", "4"], "docs 4 Example Ltd"),
    ];
    assert_eq!(found, expected.map(|(one, source)| (one, source.into())));
}

/// `apt-cache show` can fail, and the update is there also then.
#[test]
fn an_update_without_an_answer_about_its_source_has_none() {
    let known = read_versions(TABLES, &BTreeMap::new());
    let installed = read_installed(INSTALLED);
    let updates = updates(&offered(&installed, &known), &read_shown(""));
    assert_eq!(updates.len(), 3);
    for one in updates {
        assert_eq!((one.source, one.source_version), Default::default());
    }
}

#[test]
fn no_part_has_the_address_of_a_package_source() {
    let (packages, updates) = all();
    let all = format!("{packages:?}{updates:?}");
    for part in ["do-not-send-me", "packages.example", "http", "file:"] {
        assert!(!all.contains(part), "{part}: {all}");
    }
}

/// Before the first `apt-get update`, `apt` knows only the installed packages.
#[test]
fn without_package_lists_there_is_no_source() {
    let sources = " 100 /var/lib/dpkg/status\n     release a=now\nPinned packages:\n";
    let sources = format!("Package files:\n{sources}");
    assert_eq!(read_sources(&sources).len(), 0);
}

#[test]
fn the_newest_list_gives_the_age_of_all() {
    let folder = std::env::temp_dir().join(format!("infra-lists-{}", std::process::id()));
    std::fs::create_dir_all(folder.join("partial")).unwrap();
    let now = SystemTime::now();
    let age = || age_of_lists(&folder, now);
    let write = |name: &str, seconds| {
        let time = now - Duration::from_secs(seconds);
        let file = File::create(folder.join(name)).unwrap();
        file.set_modified(time).unwrap();
    };
    // Before the first `apt-get update`, only these two can be there.
    write("lock", 5);
    assert_eq!(age(), None);
    write("archive.example_dists_noble_InRelease", 9_000_000);
    write("archive.example_dists_noble-updates_InRelease", 1_036_800);
    assert_eq!(age(), Some(1_036_800));
    let future = File::create(folder.join("security")).unwrap();
    future.set_modified(now + Duration::from_secs(60)).unwrap();
    assert_eq!(age(), Some(0));
    std::fs::remove_dir_all(&folder).unwrap();
    assert_eq!(age(), None);
}

/// `apt` takes a name alone for the architecture of the Machine, and prints each other one.
#[test]
fn a_package_of_another_architecture_has_it_in_its_name() {
    let installed = read_installed(INSTALLED);
    let own = own_architecture(&installed);
    let names: Vec<_> = installed
        .iter()
        .map(|one| (one.argument(), one.printed(own)))
        .collect();
    let has = |argument: &str, printed: &str| names.contains(&(argument.into(), printed.into()));
    assert!(has("libc6:amd64", "libc6"), "{names:?}");
    assert!(has("libc6:i386", "libc6:i386"), "{names:?}");
    assert!(has("docs", "docs"), "{names:?}");
}

/// More packages than one `apt-cache` gets must keep what the first and each further one says.
#[tokio::test]
async fn several_groups_of_packages_say_the_same_as_one() {
    let has = |path| std::path::Path::new(path).exists();
    if !has(APT_CACHE) || !has(DPKG_QUERY) {
        return;
    }
    let said = read_from(DPKG_QUERY, &SHOW).await.unwrap();
    let installed = read_installed(&said);
    let some = &installed[..installed.len().min(5)];
    let (_, one) = ask_apt(some, some.len()).await.unwrap();
    let (_, several) = ask_apt(some, 2).await.unwrap();
    assert!(!one.is_empty());
    assert_eq!(several, one);
}

/// Each installed version of `apt` itself is one that it can show, also when no package source offers it.
#[tokio::test]
async fn apt_shows_the_source_of_a_version() {
    let has = |path| std::path::Path::new(path).exists();
    if !has(APT_CACHE) || !has(DPKG_QUERY) {
        return;
    }
    let said = read_from(DPKG_QUERY, &SHOW).await.unwrap();
    let installed = read_installed(&said);
    let one = installed.iter().find(|one| one.name == "libc6").unwrap();
    let offered = [Offered {
        installed: one,
        version: one.version,
        origins: Vec::new(),
    }];
    let shown = ask_about(&offered).await.unwrap();
    let source = read_shown(&shown)[&(one.name, one.version)];
    assert_eq!(source, (one.source, one.source_version));
}
