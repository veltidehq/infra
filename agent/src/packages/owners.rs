//! Which installed package has a file that an update replaced. The new file can have another name, for example
//! `libz.so.1.3.1` in place of `libz.so.1.2.11`.

use std::collections::{BTreeMap, BTreeSet};

use infra_protocol::{Package, Reason};

use super::PackageSystem;
use super::rpm::{RPM, value_of};
use crate::program::read_with_code;

const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
/// `dpkg-query` takes each of these as a part of a pattern.
const PATTERN_SIGNS: [char; 4] = ['*', '?', '[', '\\'];
/// Memory and devices, which no package has.
const NO_FILES: [&str; 3] = ["/memfd:", "/dev/", "/SYSV"];
/// The exit code when a path has no package.
const NO_PACKAGE: i32 = 1;
/// Linux limits the length of all arguments.
const PATHS_AT_ONCE: usize = 1_000;
const NAME_AND_ARCHITECTURE: &str = "--queryformat=%{NAME}\\t%{ARCH}\\n";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub name: String,
    pub architecture: String,
}

/// The owner of each path that has one.
pub async fn owners<'a>(
    system: PackageSystem,
    paths: &BTreeSet<&'a str>,
    installed: &[Package],
) -> Result<BTreeMap<&'a str, Owner>, Reason> {
    let names = paths.iter().map(|path| (*path, names_after(path, system)));
    let names: Vec<_> = names.collect();
    match system {
        PackageSystem::Dpkg => {
            let all: BTreeSet<_> = names.iter().flat_map(|(_, names)| names).collect();
            let all: Vec<_> = all.into_iter().map(String::as_str).collect();
            let mut said = String::new();
            for part in all.chunks(PATHS_AT_ONCE) {
                let arguments = ["--search", "--"].iter().chain(part).copied();
                let arguments: Vec<_> = arguments.collect();
                said += &read_with_code(DPKG_QUERY, &arguments, NO_PACKAGE).await?;
            }
            let known = read_owners(&said, installed);
            let owner = |names: &[String]| names.iter().find_map(|name| known.get(name.as_str()));
            let found = names
                .iter()
                .filter_map(|(path, names)| Some((*path, owner(names)?.clone())));
            Ok(found.collect())
        }
        PackageSystem::Rpm => {
            let mut found = BTreeMap::new();
            for (path, names) in names {
                if let Some(owner) = owner_in_rpm(&names).await? {
                    found.insert(path, owner);
                }
            }
            Ok(found)
        }
    }
}

/// NOTE: one path for each start, because the exit code is the number of paths without a package.
async fn owner_in_rpm(names: &[String]) -> Result<Option<Owner>, Reason> {
    for name in names {
        let question = ["--query", NAME_AND_ARCHITECTURE, "--file", name];
        let said = read_with_code(RPM, &question, NO_PACKAGE).await?;
        // Without a package, `rpm` says it in words here.
        if let Some((name, architecture)) = said.lines().find_map(|line| line.split_once('\t')) {
            return Ok(Some(Owner {
                name: name.to_owned(),
                architecture: value_of(architecture).unwrap_or_default().to_owned(),
            }));
        }
    }
    Ok(None)
}

/// The names that the file can have after the update: its own, and the ones of a library with a shorter number.
/// An older `dpkg` lists its files without `/usr`. `rpm` finds them by their folder, whatever its name is.
fn names_after(path: &str, system: PackageSystem) -> Vec<String> {
    let is_no_file = NO_FILES.iter().any(|start| path.starts_with(start));
    if is_no_file || path.contains(PATTERN_SIGNS) {
        return Vec::new();
    }
    let mut names = vec![path];
    let numbers = path.rfind(".so.").map(|place| place + ".so.".len());
    let mut shorter = path;
    while let Some((before, _)) = shorter.rsplit_once('.') {
        // NOTE: never `libz.so` itself, because a package for developers has it.
        if numbers.is_none_or(|numbers| before.len() <= numbers) {
            break;
        }
        names.push(before);
        shorter = before;
    }
    let both = |name: &str| {
        let short = name
            .strip_prefix("/usr")
            .filter(|rest| rest.starts_with('/') && system == PackageSystem::Dpkg);
        [Some(name.to_owned()), short.map(str::to_owned)]
    };
    names.into_iter().flat_map(both).flatten().collect()
}

/// The lines of `dpkg-query --search`, for example `libssl3t64:amd64: /usr/lib/libssl.so.3`. Only some have the architecture.
fn read_owners<'a>(said: &'a str, installed: &[Package]) -> BTreeMap<&'a str, Owner> {
    let owner = |line| {
        let (packages, path) = str::split_once(line, ": ")?;
        let package = packages.split(", ").next()?;
        // `diversion by dash from` is no package.
        if package.contains(' ') {
            return None;
        }
        let (name, architecture) = match package.split_once(':') {
            Some((name, architecture)) => (name, architecture),
            None => {
                let own = installed.iter().find(|one| one.name == package)?;
                (package, own.architecture.as_str())
            }
        };
        let owner = Owner {
            name: name.to_owned(),
            architecture: architecture.to_owned(),
        };
        Some((path, owner))
    };
    said.lines().filter_map(owner).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, architecture: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: architecture.to_owned(),
            source: String::new(),
            source_version: String::new(),
            module_stream: None,
            origins: Vec::new(),
            other_origins: Vec::new(),
            newer_origins: Vec::new(),
            is_held: false,
        }
    }

    #[test]
    fn a_library_can_have_a_shorter_number_after_the_update() {
        let expected = [
            "/usr/lib/libz.so.1.2.11",
            "/lib/libz.so.1.2.11",
            "/usr/lib/libz.so.1.2",
            "/lib/libz.so.1.2",
            "/usr/lib/libz.so.1",
            "/lib/libz.so.1",
        ];
        let names_in_rpm = names_after("/usr/lib/libz.so.1.2.11", PackageSystem::Rpm);
        let without_short = expected.iter().filter(|name| name.starts_with("/usr"));
        assert!(names_in_rpm.iter().eq(without_short));
        let names_after = |path| names_after(path, PackageSystem::Dpkg);
        assert_eq!(names_after("/usr/lib/libz.so.1.2.11"), expected);
        assert_eq!(names_after("/lib/libssl.so.3"), ["/lib/libssl.so.3"]);
        for path in ["/opt/a-1.2.so", "/opt/tool.1.2", "/usrlocal/x"] {
            assert_eq!(names_after(path), [path]);
        }
        for path in [
            "/tmp/*",
            "/tmp/a?",
            "/tmp/[a]",
            "/tmp/a\\012b",
            "/memfd:a",
            "/dev/zero",
        ] {
            assert!(names_after(path).is_empty(), "{path}");
        }
    }

    #[test]
    fn each_line_of_dpkg_names_a_package_and_its_architecture() {
        let said = "libssl3t64:amd64: /usr/lib/x86_64-linux-gnu/libssl.so.3
openssl: /usr/bin/openssl
diversion by dash from: /bin/sh
diversion by dash to: /bin/sh.distrib
local diversion from: /usr/bin/a
base-files, filesystem: /usr/lib/both
gone: /usr/bin/gone
";
        let installed = [package("openssl", "arm64"), package("base-files", "all")];
        let owners = read_owners(said, &installed);
        let owners: Vec<_> = owners
            .iter()
            .map(|(path, one)| (*path, one.name.as_str(), one.architecture.as_str()))
            .collect();
        let expected = [
            ("/usr/bin/openssl", "openssl", "arm64"),
            ("/usr/lib/both", "base-files", "all"),
            (
                "/usr/lib/x86_64-linux-gnu/libssl.so.3",
                "libssl3t64",
                "amd64",
            ),
        ];
        assert_eq!(owners, expected);
    }

    #[tokio::test]
    async fn a_file_of_this_computer_has_its_package() {
        if !std::path::Path::new(DPKG_QUERY).exists() {
            return;
        }
        let paths = BTreeSet::from(["/usr/bin/dpkg-query", "/tmp/no-such-file", "/tmp/*"]);
        let installed = [package("dpkg", "amd64")];
        let found = owners(PackageSystem::Dpkg, &paths, &installed).await;
        let expected = Owner {
            name: "dpkg".to_owned(),
            architecture: "amd64".to_owned(),
        };
        assert_eq!(
            found,
            Ok(BTreeMap::from([("/usr/bin/dpkg-query", expected)]))
        );
    }
}
