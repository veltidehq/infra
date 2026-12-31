//! The facts of this Machine for a report. It only reads, and the Server decides what the facts mean.

mod kernel;
mod processes;
mod services;
mod system;
mod used_files;

use std::fmt;
use std::io;

use infra_protocol::{Facts, Reason, clean};

use crate::packages;

pub use used_files::UsedFile;

const RUNNING_KERNEL: &str = "/proc/sys/kernel/osrelease";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Without this part, a report says nothing useful. Each other part can be unknown.
#[derive(Debug)]
pub struct Error {
    path: &'static str,
    cause: io::ErrorKind,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { path, cause } = self;
        write!(formatter, "The Agent cannot read {path}: {cause}.")
    }
}

impl std::error::Error for Error {}

pub async fn collect() -> Result<Facts, Error> {
    let known = packages::installed().await;
    let uses = match used_files::replaced() {
        Ok(files) => packages::old_versions(&files, &known).await,
        Err(error) => {
            tracing::warn!(%error, "the Agent does not know which processes use an old version");
            packages::Uses::unknown(Reason::Failed)
        }
    };
    let running_kernel = read(RUNNING_KERNEL)?;
    Ok(Facts {
        system: system::read(),
        boot_id: read(BOOT_ID)?,
        running_kernel_version: kernel::running_version(&running_kernel),
        running_kernel,
        next_kernel: kernel::next().await,
        virtual_machines: processes::virtual_machines()?,
        managed_node: system::managed_node(),
        repository_version: known.repository_version,
        services: services::read().await,
        packages: known.packages,
        updates: known.updates,
        package_lists_published_at: known.lists_published_at,
        snaps: packages::snaps().await,
        old_versions: uses.old_versions,
        are_removed_packages_known: uses.are_removed_packages_known,
    })
}

fn read(path: &'static str) -> Result<String, Error> {
    let text = std::fs::read_to_string(path).map_err(|error| Error {
        path,
        cause: error.kind(),
    })?;
    Ok(clean(text.trim()))
}

#[cfg(test)]
mod tests {
    use infra_protocol::{Fact, PROTOCOL_VERSION, Report};

    use super::*;

    /// This reads the computer of the test. Tests in containers know what a Machine has.
    #[tokio::test]
    async fn the_facts_of_this_computer_are_a_report_that_the_server_takes() {
        let facts = collect().await.unwrap();
        let running = std::process::Command::new("uname").arg("-r").output();
        let running = String::from_utf8(running.unwrap().stdout).unwrap();
        assert_eq!(facts.running_kernel, running.trim());
        assert_eq!(facts.boot_id.len(), 36, "{}", facts.boot_id);
        // The runners of CI have a kernel of Ubuntu, which says its version.
        if let Ok(signature) = std::fs::read_to_string("/proc/version_signature") {
            let version = facts.running_kernel_version.as_ref().unwrap();
            assert!(signature.contains(version), "{signature} {version}");
        }
        assert!(!facts.system.id.is_empty() && !facts.system.name.is_empty());
        let lists_published_at = facts.package_lists_published_at;
        let report = Report {
            protocol_version: PROTOCOL_VERSION,
            session_id: "another ID".to_owned(),
            request_number: 1,
            machine_id: "an ID".to_owned(),
            agent_version: "0.1.0".to_owned(),
            facts,
        };
        assert!(report.is_permitted());
        if std::path::Path::new("/run/systemd/system").exists() {
            let services = report.facts.services.known().unwrap();
            // Without them, a service that somebody stopped is not in the report.
            for state in ["active", "inactive"] {
                assert!(services.iter().any(|one| one.state == state), "{state}");
            }
        }
        if std::path::Path::new("/usr/bin/dpkg-query").exists() {
            let packages = report.facts.packages.known().unwrap();
            assert!(packages.iter().any(|one| one.name == "dpkg"));
            assert!(report.facts.updates != Fact::Unknown(Reason::Failed));
            let lists = std::fs::read_dir("/var/lib/apt/lists")
                .into_iter()
                .flatten();
            let mut lists = lists
                .map(|one| one.unwrap())
                .filter(|one| one.file_name() != "lock" && one.metadata().unwrap().is_file());
            let has_lists = lists.next().is_some();
            assert_eq!(lists_published_at.is_some(), has_lists);
        }
    }

    #[test]
    fn a_file_that_nobody_can_read_has_its_name_in_the_error() {
        let error = read("/proc/no-such-file").unwrap_err().to_string();
        let expected = "The Agent cannot read /proc/no-such-file: entity not found.";
        assert_eq!(error, expected);
    }
}
