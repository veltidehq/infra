//! The packages of `dpkg`, with the origins and the offered versions that `apt` knows. It never asks a package source.

mod offered;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::time::SystemTime;

use infra_protocol::{Fact, ORIGINS_LIMIT, Package, Reason, clean};
use tracing::warn;

use super::{Known, PackageSystem};
use crate::program::{Error, read_from};
use offered::{ask_about, offered, read_shown, updates};

const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const SHOW: [&str; 2] = [
    "--show",
    "--showformat=${db:Status-Want}\\t${db:Status-Status}\\t${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\n",
];
/// `apt` gives each file here the time of its publication.
const LISTS: &str = "/var/lib/apt/lists";
/// The one file there that is no list. Its time is the one of the first `apt-get update`.
const LOCK: &str = "lock";
const APT_CACHE: &str = "/usr/bin/apt-cache";
const POLICY: [&str; 6] = question("policy");
/// How many packages one `apt-cache` gets, because Linux limits the length of all arguments.
const PACKAGES_AT_ONCE: usize = 5_000;
/// Its own architecture is always the one of the Machine.
const DPKG: &str = "dpkg";
/// For each architecture, for example documentation.
const EACH_ARCHITECTURE: &str = "all";

/// Without the names of the two cache files, `apt-cache` writes none.
const fn question(command: &str) -> [&str; 6] {
    [
        "-o",
        "Dir::Cache::pkgcache=",
        "-o",
        "Dir::Cache::srcpkgcache=",
        command,
        "--",
    ]
}

/// One line of `dpkg-query`.
struct Installed<'a> {
    is_held: bool,
    name: &'a str,
    version: &'a str,
    architecture: &'a str,
    source: &'a str,
    source_version: &'a str,
}

/// The versions of one package that `apt` knows, the highest first.
#[derive(Default)]
struct Versions<'a> {
    candidate: &'a str,
    /// Each version with its origins.
    table: Vec<(&'a str, BTreeSet<&'a str>)>,
}

pub async fn installed() -> Result<Known, Reason> {
    let said = read_from(DPKG_QUERY, &SHOW).await?;
    let installed = read_installed(&said);
    // Another system can have the program `dpkg` too, but not its packages.
    if installed.is_empty() {
        return Err(Reason::UnsupportedSystem);
    }
    let answers = ask_apt(&installed, PACKAGES_AT_ONCE).await;
    let known = |versions: &BTreeMap<_, _>, updates| Known {
        system: Some(PackageSystem::Dpkg),
        packages: Fact::of_list(packages(&installed, versions)),
        updates,
        lists_published_at: newest_list(Path::new(LISTS)),
        repository_version: None,
    };
    let Ok((sources, tables)) = answers else {
        return Ok(known(&BTreeMap::new(), Fact::Unknown(Reason::Failed)));
    };
    let sources = read_sources(&sources);
    let versions = read_versions(&tables, &sources);
    let updates = if sources.is_empty() {
        Fact::Unknown(Reason::NoPackageLists)
    } else {
        let offered = offered(&installed, &versions);
        // Without this answer, each update is still there, and only its source is not known.
        let said = ask_about(&offered).await.unwrap_or_else(|error| {
            warn!(cause = ?error, "apt does not say the sources of the updates");
            String::new()
        });
        Fact::of_list(updates(&offered, &read_shown(&said)))
    };
    Ok(known(&versions, updates))
}

/// When the newest list was published, in seconds since 1970. `None` without a list, or when nobody can read the folder.
fn newest_list(folder: &Path) -> Option<u64> {
    let published = |file: io::Result<std::fs::DirEntry>| {
        let file = file.ok().filter(|file| file.file_name() != LOCK)?;
        let file = file.metadata().ok().filter(std::fs::Metadata::is_file)?;
        file.modified().ok()
    };
    let newest = std::fs::read_dir(folder)
        .ok()?
        .filter_map(published)
        .max()?;
    let since_1970 = newest.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    Some(since_1970.as_secs())
}

/// What `apt-cache policy` says about its package sources, and then about each package.
async fn ask_apt(installed: &[Installed<'_>], at_once: usize) -> Result<(String, String), Error> {
    let sources = read_from(APT_CACHE, &POLICY).await?;
    let names: Vec<_> = installed.iter().map(Installed::argument).collect();
    let tables = ask_in_groups(&POLICY, &names, at_once).await?;
    Ok((sources, tables))
}

async fn ask_in_groups(
    question: &[&str],
    packages: &[String],
    at_once: usize,
) -> Result<String, Error> {
    let mut said = String::new();
    for packages in packages.chunks(at_once) {
        let packages = packages.iter().map(String::as_str);
        let arguments: Vec<_> = question.iter().copied().chain(packages).collect();
        said += &read_from(APT_CACHE, &arguments).await?;
    }
    Ok(said)
}

impl Installed<'_> {
    /// The name for `apt`, which takes another architecture for a name alone when only that one is installed.
    fn argument(&self) -> String {
        if self.architecture == EACH_ARCHITECTURE {
            self.name.to_owned()
        } else {
            format!("{}:{}", self.name, self.architecture)
        }
    }

    /// The name as `apt` prints it: with the architecture only when it is not the one of the Machine.
    fn printed(&self, own_architecture: &str) -> String {
        if self.architecture == own_architecture {
            self.name.to_owned()
        } else {
            self.argument()
        }
    }
}

fn read_installed(said: &str) -> Vec<Installed<'_>> {
    let installed = |line| {
        let columns: Vec<&str> = str::split(line, '\t').collect();
        let [
            want,
            status,
            name,
            version,
            architecture,
            source,
            source_version,
        ] = columns[..]
        else {
            return None;
        };
        // The files of each other state are there, also when an installation did not end.
        let is_installed = !["config-files", "not-installed"].contains(&status);
        (is_installed && !version.is_empty()).then_some(Installed {
            is_held: want == "hold",
            name,
            version,
            architecture,
            source,
            source_version,
        })
    };
    said.lines().filter_map(installed).collect()
}

/// The origin of each package source. The key is the text that stands for the source in the table of a package.
fn read_sources(said: &str) -> BTreeMap<&str, &str> {
    let mut sources = BTreeMap::new();
    let mut last = "";
    for line in said.lines() {
        if let Some(source) = source_in(line) {
            last = source;
            sources.insert(last, "");
        } else if let Some(release) = line.trim().strip_prefix("release ") {
            let field = |name| release.split(',').find_map(|one| one.strip_prefix(name));
            // This is the list of the installed packages, and nobody offers it.
            if field("a=") == Some("now") {
                sources.remove(last);
            } else {
                sources.insert(last, field("o=").unwrap_or_default());
            }
        }
    }
    sources
}

/// The text after the priority, for example `500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages`.
fn source_in(line: &str) -> Option<&str> {
    let (priority, source) = line.trim().split_once(' ')?;
    priority.parse::<i32>().is_ok().then_some(source)
}

/// The versions of each package, by the name that `apt` prints.
fn read_versions<'a>(
    said: &'a str,
    sources: &BTreeMap<&'a str, &'a str>,
) -> BTreeMap<&'a str, Versions<'a>> {
    let mut packages = BTreeMap::new();
    let mut name = "";
    let mut versions = Versions::default();
    for line in said.lines() {
        if !line.starts_with(' ') {
            packages.insert(name, std::mem::take(&mut versions));
            name = line.strip_suffix(':').unwrap_or_default();
        } else if let Some(candidate) = line.strip_prefix("  Candidate: ") {
            versions.candidate = candidate;
        } else if let Some(source) = line.strip_prefix("       ") {
            let origin = source_in(source).and_then(|source| sources.get(source));
            if let (Some(origin), Some((_, origins))) = (origin, versions.table.last_mut()) {
                origins.insert(origin);
            }
        } else if let Some(row) = line
            .strip_prefix(" *** ")
            .or_else(|| line.strip_prefix("     "))
        {
            let version = row.split(' ').next().unwrap_or_default();
            versions.table.push((version, BTreeSet::new()));
        }
    }
    packages.insert(name, versions);
    packages
}

fn own_architecture<'a>(installed: &[Installed<'a>]) -> &'a str {
    let dpkg = installed.iter().find(|one| one.name == DPKG);
    dpkg.map(|one| one.architecture).unwrap_or_default()
}

fn packages(installed: &[Installed], known: &BTreeMap<&str, Versions>) -> Vec<Package> {
    let own = own_architecture(installed);
    let package = |one: &Installed| {
        let versions = known.get(one.printed(own).as_str());
        let table = versions.map(|versions| versions.table.as_slice());
        let table = table.unwrap_or_default();
        let place = table
            .iter()
            .position(|(version, _)| *version == one.version);
        let newer = &table[..place.unwrap_or_default()];
        let is_installed = |(version, _): &&(&str, _)| *version == one.version;
        let (own_rows, others): (Vec<_>, Vec<_>) = table.iter().partition(is_installed);
        Package {
            name: clean(one.name),
            version: clean(one.version),
            architecture: clean(one.architecture),
            source: clean(one.source),
            source_version: clean(one.source_version),
            module_stream: None,
            origins: origins(own_rows),
            other_origins: origins(others),
            newer_origins: origins(newer),
            is_held: one.is_held,
        }
    };
    installed.iter().map(package).collect()
}

fn origins<'a>(rows: impl IntoIterator<Item = &'a (&'a str, BTreeSet<&'a str>)>) -> Vec<String> {
    let origins: BTreeSet<_> = rows.into_iter().flat_map(|(_, origins)| origins).collect();
    let origins = origins.into_iter().take(ORIGINS_LIMIT);
    origins.map(|origin| clean(origin)).collect()
}

#[cfg(test)]
mod tests;
