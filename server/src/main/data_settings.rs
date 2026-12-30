//! The settings of the Vulnerability Data: its source, its folder and the program Grype.

use std::env;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, ensure};
use url::{Host, Url};

use crate::vulndata::Settings;

const DATA_SOURCE: &str = "INFRA_DATA_SOURCE";
const ANCHORE: &str = "https://grype.anchore.io/databases/v6/latest.json";
/// Below the build output, so that a checkout never takes 4 GB of data for a source file.
const DATA_FOLDER: &str = "target/vulnerability-data";
const GRYPE: &str = "INFRA_GRYPE";

pub fn read(setting: &impl Fn(&str) -> Option<String>) -> Result<Settings> {
    // Compose gives an empty text for a setting that is not there.
    let given = |name| setting(name).filter(|value| !value.is_empty());
    Ok(Settings {
        source: read_data_source(given(DATA_SOURCE))?,
        folder: read_data_folder(given("INFRA_DATA_DIR"))?,
        grype: find_grype(given(GRYPE), setting("PATH"))?,
    })
}

pub fn is_this_machine(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// The address of the listing. Without TLS, anybody on the way could give other data with its own checksum.
fn read_data_source(setting: Option<String>) -> Result<Url> {
    let source = Url::parse(setting.as_deref().unwrap_or(ANCHORE))
        .map_err(|_| anyhow!("{DATA_SOURCE} is not an address"))?;
    ensure!(
        source.scheme() == "https" || (source.scheme() == "http" && is_this_machine(&source)),
        "{DATA_SOURCE} does not start with https://, which only an address of this machine can leave out"
    );
    // NOTE: Settings shows the address to everybody, so it must not have a secret.
    ensure!(
        source.username().is_empty()
            && source.password().is_none()
            && source.query().is_none()
            && source.fragment().is_none(),
        "{DATA_SOURCE} has a user, a password, a query or a fragment"
    );
    Ok(source)
}

/// The full path, because Grype starts in another folder.
fn read_data_folder(setting: Option<String>) -> Result<PathBuf> {
    let folder = setting.unwrap_or_else(|| DATA_FOLDER.to_owned());
    std::path::absolute(folder).context("INFRA_DATA_DIR is not usable as a folder")
}

/// A path, or a name in `PATH`. NOTE: Grype starts without an environment, which a shim of mise needs.
fn find_grype(setting: Option<String>, path: Option<String>) -> Result<PathBuf> {
    let grype = setting.unwrap_or_else(|| "grype".to_owned());
    let places = if grype.contains('/') {
        vec![PathBuf::from(&grype)]
    } else {
        let folders = path.unwrap_or_default();
        env::split_paths(&folders)
            .map(|folder| folder.join(&grype))
            .collect()
    };
    let is_program = |place: &PathBuf| {
        let file = place.metadata();
        file.is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
    };
    let found = places.into_iter().find(is_program);
    let found = found.with_context(|| format!("{GRYPE} names no program that can start"))?;
    std::path::absolute(found).with_context(|| format!("{GRYPE} is not usable as a path"))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::tests::config;
    use super::*;

    #[test]
    fn the_source_of_the_data_is_https_or_this_machine_and_has_no_secret() {
        assert_eq!(config(&[]).unwrap().data.source.as_str(), ANCHORE);
        let empty = config(&[(DATA_SOURCE, "")]).unwrap();
        assert_eq!(empty.data.source.as_str(), ANCHORE);
        for good in [
            "https://data.example/grype/latest.json",
            "http://127.0.0.1:9000/latest.json",
            "http://localhost/latest.json",
            "http://[::1]/latest.json",
        ] {
            let read = config(&[(DATA_SOURCE, good)]).unwrap();
            assert_eq!(read.data.source.as_str(), good);
        }
        for bad in [
            "http://data.example/hidden.json",
            "http://10.0.0.1/hidden.json",
            "https://hidden@data.example/latest.json",
            "https://user:hidden@data.example/latest.json",
            "https://data.example/latest.json?token=hidden",
            "https://data.example/latest.json#hidden",
            "ftp://127.0.0.1/hidden.json",
            "file:///hidden.json",
            "hidden",
        ] {
            let error = config(&[(DATA_SOURCE, bad)]).err().unwrap();
            let error = format!("{error:#}");
            assert!(error.contains(DATA_SOURCE), "{bad}: {error}");
            assert!(!error.contains("hidden"), "{bad}: {error}");
        }
    }

    #[test]
    fn grype_is_a_path_or_a_name_in_path() {
        let found = config(&[(GRYPE, "sh"), ("PATH", "/no-such-folder:/bin")]).unwrap();
        assert_eq!(found.data.grype, Path::new("/bin/sh"));
        assert_eq!(config(&[]).unwrap().data.grype, Path::new("/bin/sh"));
        for (grype, path) in [
            ("sh", ""),
            ("", "/no-such-folder"),
            ("/bin/no-hidden-program", "/bin"),
            // A file that is no program, and a folder.
            ("/etc/passwd", ""),
            ("/bin", ""),
        ] {
            let error = config(&[(GRYPE, grype), ("PATH", path)]).err().unwrap();
            let error = format!("{error:#}");
            assert!(error.contains(GRYPE), "{grype}: {error}");
            assert!(!error.contains("hidden"), "{grype}: {error}");
        }
    }

    /// Grype starts in another folder, so it cannot use a path from the folder of the Server.
    #[test]
    fn each_path_is_a_full_one() {
        let here = env::current_dir().unwrap();
        let folder = |settings| config(settings).unwrap().data.folder;
        assert_eq!(folder(&[]), here.join(DATA_FOLDER));
        assert_eq!(folder(&[("INFRA_DATA_DIR", "")]), here.join(DATA_FOLDER));
        assert_eq!(folder(&[("INFRA_DATA_DIR", "data")]), here.join("data"));
        assert_eq!(folder(&[("INFRA_DATA_DIR", "/data")]), Path::new("/data"));
        let up = "../".repeat(here.components().count());
        let grype = config(&[(GRYPE, &format!("{up}bin/sh"))]).unwrap();
        assert!(grype.data.grype.is_absolute(), "{:?}", grype.data.grype);
    }
}
