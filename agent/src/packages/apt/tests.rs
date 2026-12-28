//! Tests with the output of the real programs of Ubuntu 26.04, with other names. The tests in containers run them.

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

const INSTALLED: &str = "install\tinstalled\tdpkg\t1.23\tamd64\tdpkg
hold\tinstalled\tlinux-image\t7.0.0-48.48\tamd64\tlinux-meta
install\tinstalled\tlibc6\t2.43-2\tamd64\tglibc
install\tinstalled\tlibc6\t2.43-1\ti386\tglibc
install\thalf-configured\tpinned\t2.0\tamd64\tpinned
deinstall\tconfig-files\tgone\t1.0\tamd64\tgone
unknown\tnot-installed\tnever\t\t\tnever
install\tinstalled\tlocal\t1:0.1~a\tamd64\tlocal
install\tinstalled\tdocs\t3\tall\tdocs
";

fn all() -> (Vec<Package>, Vec<Update>) {
    let sources = read_sources(SOURCES);
    let known = read_versions(TABLES, &sources);
    let installed = read_installed(INSTALLED);
    (packages(&installed, &known), updates(&installed, &known))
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
        ("docs 3 all docs", "|Example Ltd", "Example Ltd"),
    ];
    let expected = expected.map(|(names, own, other)| (names.into(), own.into(), other.into()));
    assert_eq!(found, expected);
    assert_eq!(packages[4].other_origins, ["", "Example Ltd"]);
    let held: Vec<_> = packages.iter().filter(|one| one.is_held).collect();
    assert!(held.len() == 1 && held[0].name == "linux-image", "{held:?}");
}

#[test]
fn an_update_is_a_candidate_above_the_installed_version() {
    let (_, updates) = all();
    let found = updates.iter();
    let found: Vec<_> = found
        .map(|one| [&*one.name, &one.architecture, &one.version])
        .collect();
    // Also the one of a held package. A pin to an older version is no update.
    let expected = [
        ["linux-image", "amd64", "7.0.0-56.56"],
        ["libc6", "i386", "2.43-2"],
        ["docs", "all", "4"],
    ];
    assert_eq!(found, expected);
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
