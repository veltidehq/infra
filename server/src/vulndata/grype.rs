//! The four uses of Grype: unpack the data, prove with a package of known vulnerabilities that it finds them, find the
//! vulnerabilities of packages, and describe one vulnerability.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::Timestamp;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;

use super::Error;
use super::found::{self, Found, Vulnerability};
use super::package::{Package, Release};
use super::program::{self, Limits};

const MEMORY: u64 = 4 << 30;
const IMPORT_LIMITS: Limits = Limits {
    time: Duration::from_secs(30 * 60),
    memory: MEMORY,
    output: 1 << 20,
};
const MATCH_LIMITS: Limits = Limits {
    time: Duration::from_secs(5 * 60),
    memory: MEMORY,
    output: 64 << 20,
};
const DESCRIBE_LIMITS: Limits = Limits {
    time: Duration::from_secs(60),
    memory: MEMORY,
    output: 8 << 20,
};
/// A package of Ubuntu 24.04 whose fixes are published, so data without a vulnerability for it is useless.
const VULNERABLE: &str = "pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?arch=amd64&distro=ubuntu-24.04\n";
/// What Go and SQLite say about a full disk.
const DISK_FULL: [&str; 2] = ["no space left on device", "database or disk is full"];

/// Grype with the data in one folder. Each file that it reads is in `work`, and the Server wrote it.
pub struct Grype<'a> {
    pub server: &'a Path,
    pub program: &'a Path,
    pub work: &'a Path,
    /// The folder of one version of the data.
    pub data: &'a Path,
}

/// What the data says about some packages of one release.
pub struct OfRelease {
    /// Its vendor gives no more security updates.
    pub is_ended: bool,
    /// The vulnerabilities of each package, in the same order. `None` for a release without data.
    pub packages: Option<Vec<Vec<Vulnerability>>>,
}

#[derive(Deserialize)]
struct Answer {
    matches: Vec<IgnoredAny>,
    descriptor: Descriptor,
}

#[derive(Deserialize)]
struct Descriptor {
    db: Database,
}

#[derive(Deserialize)]
struct Database {
    status: Status,
}

#[derive(Deserialize)]
struct Status {
    built: Timestamp,
}

impl Grype<'_> {
    pub async fn import(&self, archive: &Path) -> Result<(), Error> {
        let arguments = ["db".as_ref(), "import".as_ref(), archive.as_os_str()];
        self.run(&arguments, IMPORT_LIMITS).await?;
        Ok(())
    }

    /// Fails when the data has another time than the listing, or when Grype finds nothing with it.
    pub async fn prove(&self, published_at: Timestamp) -> Result<(), Error> {
        let packages = self.work.join("packages.txt");
        tokio::fs::write(&packages, VULNERABLE).await?;
        let mut input = std::ffi::OsString::from("purl:");
        input.push(&packages);
        let arguments = [input.as_os_str(), "--output".as_ref(), "json".as_ref()];
        let said = self.run(&arguments, MATCH_LIMITS).await?;
        judge(&said, published_at)
    }

    /// All packages have this release. NOTE: an error can have words about a package, so nobody may write it to the log when there is one.
    pub async fn find(&self, release: &Release, packages: &[Package]) -> Result<OfRelease, Error> {
        let (packages_file, template) = (self.work.join("packages.json"), self.work.join("answer"));
        let input = release.input(packages).to_string();
        tokio::fs::write(&packages_file, input).await?;
        tokio::fs::write(&template, found::TEMPLATE).await?;
        let mut input = std::ffi::OsString::from("sbom:");
        input.push(&packages_file);
        let arguments = [
            input.as_os_str(),
            "--output".as_ref(),
            "template".as_ref(),
            "--template".as_ref(),
            template.as_os_str(),
        ];
        let said = self.run(&arguments, MATCH_LIMITS).await?;
        let controls = release.number_of_controls();
        let Found {
            is_release_ended,
            mut of_packages,
        } = found::read(&said, controls + packages.len())
            .map_err(|cause| Error::Failed(cause.to_owned()))?;
        let of_these = of_packages.split_off(controls);
        let has_data = of_packages.iter().any(|control| !control.is_empty());
        Ok(OfRelease {
            is_ended: is_release_ended,
            packages: has_data.then_some(of_these),
        })
    }

    /// Gives JSON with an entry for each provider that knows the ID, or an empty list.
    /// NOTE: no `--provider`, because Grype fails for one that the data does not have.
    pub async fn describe(&self, id: &str) -> Result<Vec<u8>, Error> {
        let arguments = ["db", "search", "vuln", "--output", "json", "--", id];
        self.run(&arguments.map(OsStr::new), DESCRIBE_LIMITS).await
    }

    async fn run(&self, arguments: &[&OsStr], limits: Limits) -> Result<Vec<u8>, Error> {
        let configuration = self.configure().await?;
        let mut all = vec!["--config".as_ref(), configuration.as_os_str()];
        all.extend_from_slice(arguments);
        let said = program::run(self.server, self.work, self.program, &all, limits).await;
        said.map_err(error_of)
    }

    /// NOTE: YAML can have each JSON text, so a path in it needs no rule of its own.
    async fn configure(&self) -> Result<PathBuf, Error> {
        let data = self.data.to_str();
        let data = data.ok_or_else(|| Error::Failed("INFRA_DATA_DIR is no UTF-8".to_owned()))?;
        let configuration = json!({
            "check-for-app-update": false,
            "db": {
                "cache-dir": data,
                "auto-update": false,
                "require-update-check": false,
                // Infra says itself that data is old, and uses it.
                "validate-age": false,
                // The checksum was correct before, and this would read 4 GB at each start.
                "validate-by-hash-on-start": false,
            },
        });
        let file = self.work.join("grype.yaml");
        tokio::fs::write(&file, configuration.to_string()).await?;
        Ok(file)
    }
}

fn error_of(error: program::Error) -> Error {
    match error {
        program::Error::Failed(_, words) if DISK_FULL.iter().any(|full| words.contains(full)) => {
            Error::NoSpace
        }
        // Grype ends so after an error that it knows. Each other end is no fault of the data.
        program::Error::Failed(Some(1), words) => Error::Unusable(words),
        program::Error::Failed(code, words) => {
            Error::Failed(format!("Grype ended with {code:?}: {words}"))
        }
        program::Error::NotStarted(cause) => Error::Failed(format!("Grype did not start: {cause}")),
        program::Error::TooSlow => Error::Failed("Grype was too slow".to_owned()),
        program::Error::TooMuchOutput => Error::Failed("Grype said too much".to_owned()),
    }
}

fn judge(said: &[u8], published_at: Timestamp) -> Result<(), Error> {
    let answer: Answer = serde_json::from_slice(said)
        .map_err(|error| Error::Unusable(format!("its answer is not readable: {error}")))?;
    let built = answer.descriptor.db.status.built;
    if built != published_at {
        return Err(Error::Unusable(format!("the data itself is from {built}")));
    }
    if answer.matches.is_empty() {
        return Err(Error::Unusable("a known vulnerability is missing".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_with_another_time_or_without_the_vulnerability_is_unusable() {
        let time: Timestamp = "2026-12-30T06:20:26Z".parse().unwrap();
        let said = |built: &str, matches: serde_json::Value| {
            let status = json!({"schemaVersion": "v6.1.11", "built": built, "valid": true});
            let answer = json!({"matches": matches, "descriptor": {"db": {"status": status}}});
            judge(answer.to_string().as_bytes(), time)
        };
        let found = json!([{"vulnerability": {"id": "CVE-2025-15467"}}]);
        assert_eq!(said("2026-12-30T06:20:26Z", found.clone()), Ok(()));
        for answer in [
            said("2026-12-30T06:20:27Z", found.clone()),
            said("", found),
            said("2026-12-30T06:20:26Z", json!([])),
            judge(b"", time),
        ] {
            assert!(matches!(answer, Err(Error::Unusable(_))), "{answer:?}");
        }
    }

    #[test]
    fn only_a_failure_of_grype_itself_is_a_fault_of_the_data() {
        let word =
            |code, words: &str| error_of(program::Error::Failed(code, words.to_owned())).word();
        assert_eq!(word(Some(1), "unable to open the database"), "unusable");
        assert_eq!(word(Some(2), "fatal error: out of memory"), "failed");
        assert_eq!(word(None, ""), "failed");
        for error in [program::Error::TooSlow, program::Error::TooMuchOutput] {
            assert_eq!(error_of(error).word(), "failed");
        }
        for words in [
            "write a: no space left on device",
            "database or disk is full (13)",
        ] {
            assert_eq!(word(Some(1), words), "no_space", "{words}");
        }
    }
}
