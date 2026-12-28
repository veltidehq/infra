//! The packages of `dpkg`, with the origins and the offered versions that `apt` knows. It never asks a package source.

use std::collections::{BTreeMap, BTreeSet};

use infra_protocol::{Fact, ORIGINS_LIMIT, Package, Reason, Update, clean};

use crate::program::{Error, read_from};

const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const SHOW: [&str; 2] = [
    "--show",
    "--showformat=${db:Status-Want}\\t${db:Status-Status}\\t${Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\n",
];
const APT_CACHE: &str = "/usr/bin/apt-cache";
/// Without the names of the two cache files, `apt-cache` writes none.
const POLICY: [&str; 6] = [
    "-o",
    "Dir::Cache::pkgcache=",
    "-o",
    "Dir::Cache::srcpkgcache=",
    "policy",
    "--",
];
/// How many packages one `apt-cache` gets, because Linux limits the length of all arguments.
const PACKAGES_AT_ONCE: usize = 5_000;
/// Its own architecture is always the one of the Machine.
const DPKG: &str = "dpkg";
/// For each architecture, for example documentation.
const EACH_ARCHITECTURE: &str = "all";

/// One line of `dpkg-query`.
struct Installed<'a> {
    is_held: bool,
    name: &'a str,
    version: &'a str,
    architecture: &'a str,
    source: &'a str,
}

/// The versions of one package that `apt` knows, the highest first.
#[derive(Default)]
struct Versions<'a> {
    candidate: &'a str,
    /// Each version with its origins.
    table: Vec<(&'a str, BTreeSet<&'a str>)>,
}

pub async fn installed() -> (Fact<Vec<Package>>, Fact<Vec<Update>>) {
    let unknown = |reason| (Fact::Unknown(reason), Fact::Unknown(reason));
    let said = match read_from(DPKG_QUERY, &SHOW).await {
        Ok(said) => said,
        Err(Error::Absent) => return unknown(Reason::UnsupportedSystem),
        Err(Error::Failed) => return unknown(Reason::Failed),
    };
    let installed = read_installed(&said);
    // Another system can have the program `dpkg` too, but not its packages.
    if installed.is_empty() {
        return unknown(Reason::UnsupportedSystem);
    }
    let answers = ask_apt(&installed, PACKAGES_AT_ONCE).await;
    let packages = |known: &BTreeMap<_, _>| Fact::of_list(packages(&installed, known));
    let Ok((sources, tables)) = answers else {
        return (packages(&BTreeMap::new()), Fact::Unknown(Reason::Failed));
    };
    let sources = read_sources(&sources);
    let known = read_versions(&tables, &sources);
    let updates = if sources.is_empty() {
        Fact::Unknown(Reason::NoPackageLists)
    } else {
        Fact::of_list(updates(&installed, &known))
    };
    (packages(&known), updates)
}

/// What `apt-cache policy` says about its package sources, and then about each package.
async fn ask_apt(installed: &[Installed<'_>], at_once: usize) -> Result<(String, String), Error> {
    let sources = read_from(APT_CACHE, &POLICY).await?;
    let names: Vec<_> = installed.iter().map(Installed::argument).collect();
    let mut tables = String::new();
    for names in names.chunks(at_once) {
        let names = names.iter().map(String::as_str);
        let arguments: Vec<_> = POLICY.into_iter().chain(names).collect();
        tables += &read_from(APT_CACHE, &arguments).await?;
    }
    Ok((sources, tables))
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
        let [want, status, name, version, architecture, source] = columns[..] else {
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
        let origins = |is_installed: bool| {
            let rows = table.unwrap_or_default().iter();
            let rows = rows.filter(|(version, _)| (*version == one.version) == is_installed);
            let origins: BTreeSet<_> = rows.flat_map(|(_, origins)| origins).collect();
            let origins = origins.into_iter().take(ORIGINS_LIMIT);
            origins.map(|origin| clean(origin)).collect()
        };
        Package {
            name: clean(one.name),
            version: clean(one.version),
            architecture: clean(one.architecture),
            source: clean(one.source),
            origins: origins(true),
            other_origins: origins(false),
            is_held: one.is_held,
        }
    };
    installed.iter().map(package).collect()
}

/// NOTE: the order of the table says which version is higher. A candidate below the installed version is no update.
fn updates(installed: &[Installed], known: &BTreeMap<&str, Versions>) -> Vec<Update> {
    let own = own_architecture(installed);
    let update = |one: &Installed| {
        let versions = known.get(one.printed(own).as_str())?;
        let place = |wanted: &str| {
            let mut table = versions.table.iter();
            table.position(|(version, _)| *version == wanted)
        };
        let is_higher = place(versions.candidate)? < place(one.version)?;
        is_higher.then(|| Update {
            name: clean(one.name),
            architecture: clean(one.architecture),
            version: clean(versions.candidate),
        })
    };
    installed.iter().filter_map(update).collect()
}

#[cfg(test)]
mod tests;
