//! The offered versions of the installed packages, with the source package of each one.

use std::collections::BTreeMap;

use infra_protocol::{Update, clean};

use super::{
    Installed, PACKAGES_AT_ONCE, Versions, ask_in_groups, origins, own_architecture, question,
};
use crate::program::Error;

const SHOW_VERSIONS: [&str; 6] = question("show");

/// The name and the version of a source package by the name and the version of a package.
type SourcesOf<'a> = BTreeMap<(&'a str, &'a str), (&'a str, &'a str)>;

/// A higher version of an installed package.
pub struct Offered<'a> {
    pub installed: &'a Installed<'a>,
    pub version: &'a str,
    pub origins: Vec<String>,
}

/// NOTE: the order of the table says which version is higher. A candidate below the installed version is no update.
pub fn offered<'a>(
    installed: &'a [Installed<'a>],
    known: &BTreeMap<&str, Versions<'a>>,
) -> Vec<Offered<'a>> {
    let own = own_architecture(installed);
    let offered = |one: &'a Installed<'a>| {
        let versions = known.get(one.printed(own).as_str())?;
        let place = |wanted: &str| {
            let mut table = versions.table.iter();
            table.position(|(version, _)| *version == wanted)
        };
        let is_higher = place(versions.candidate)? < place(one.version)?;
        let rows = versions.table.iter();
        let rows = rows.filter(|(version, _)| *version == versions.candidate);
        is_higher.then(|| Offered {
            installed: one,
            version: versions.candidate,
            origins: origins(rows),
        })
    };
    installed.iter().filter_map(offered).collect()
}

/// What `apt-cache show` says about each offered version.
pub async fn ask_about(offered: &[Offered<'_>]) -> Result<String, Error> {
    let version = |one: &Offered| format!("{}={}", one.installed.argument(), one.version);
    let versions: Vec<_> = offered.iter().map(version).collect();
    ask_in_groups(&SHOW_VERSIONS, &versions, PACKAGES_AT_ONCE).await
}

/// The source of each version in the answer of `apt-cache show`, for example `Source: lvm2 (2.03.16-3)`.
pub fn read_shown(said: &str) -> SourcesOf<'_> {
    let mut sources = BTreeMap::new();
    for package in said.split("\n\n") {
        let field = |name| package.lines().find_map(|line| line.strip_prefix(name));
        let (Some(name), Some(version)) = (field("Package: "), field("Version: ")) else {
            continue;
        };
        // Each part that the package leaves out is the one of the package itself.
        let source = field("Source: ").unwrap_or(name);
        let (source, source_version) = match source.split_once(" (") {
            Some((source, version)) => (source, version.trim_end_matches(')')),
            None => (source, version),
        };
        sources
            .entry((name, version))
            .or_insert((source, source_version));
    }
    sources
}

pub fn updates(offered: &[Offered], sources: &SourcesOf) -> Vec<Update> {
    let update = |one: &Offered| {
        let source = sources.get(&(one.installed.name, one.version));
        let (source, source_version) = source.copied().unwrap_or_default();
        Update {
            name: clean(one.installed.name),
            architecture: clean(one.installed.architecture),
            version: clean(one.version),
            source: clean(source),
            source_version: clean(source_version),
            origins: one.origins.clone(),
        }
    };
    offered.iter().map(update).collect()
}
