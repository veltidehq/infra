//! The old versions of installed packages that a process still uses: the replaced files, their packages and the log.

use std::collections::BTreeSet;

use infra_protocol::{Fact, OldVersion, Reason, clean};

use super::Known;
use super::logs::Log;
use super::owners::owners;
use crate::facts::UsedFile;

/// One entry for each different use. A file that no installed package has is no use.
pub async fn old_versions(files: &[UsedFile], known: &Known) -> Fact<Vec<OldVersion>> {
    let (installed, system) = match (&known.packages, known.system) {
        (Fact::Known(installed), Some(system)) => (installed, system),
        (Fact::Unknown(reason), _) => return Fact::Unknown(*reason),
        (Fact::Known(_), None) => return Fact::Unknown(Reason::Failed),
    };
    // Most Machines have none, and then no program has to start.
    if files.is_empty() {
        return Fact::Known(Vec::new());
    }
    let paths: BTreeSet<_> = files.iter().map(|one| one.path.as_str()).collect();
    let owners = match owners(system, &paths, installed).await {
        Ok(owners) if owners.is_empty() => return Fact::Known(Vec::new()),
        Ok(owners) => owners,
        Err(reason) => return Fact::Unknown(reason),
    };
    let log = Log::read(system).await;
    let used = files.iter().filter_map(|file| {
        let owner = owners.get(file.path.as_str())?;
        let version = file.replaced_at.and_then(|at| log.version_at(owner, at));
        Some(OldVersion {
            package: clean(&owner.name),
            architecture: clean(&owner.architecture),
            version: version.map(clean),
            process: file.process.clone(),
            service: file.service.clone(),
            runs_virtual_machines: file.runs_virtual_machines,
            is_first_process: file.is_first_process,
        })
    });
    let used: BTreeSet<_> = used.collect();
    Fact::of_list(used.into_iter().collect())
}
