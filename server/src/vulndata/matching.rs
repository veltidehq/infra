//! The match of packages with the active data: small parts in one line for all Machines, and halves of a part that fails.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use infra_protocol::System;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

use super::found::State;
use super::grype::Grype;
use super::package::{Key, Package, Release};
use super::results::Matched;
use super::versions::{Active, empty};
use super::{Error, VulnerabilityData};

/// How many runs of Grype there are at the same time. One needs up to 510 MB of memory with such a part.
const PLACES: usize = 2;
const PACKAGES_AT_ONCE: usize = 250;
/// A kernel has thousands of vulnerabilities, and needs up to 9 s.
const KERNELS_AT_ONCE: usize = 4;

type Taken = BTreeSet<(Uuid, Key)>;

/// What all jobs of this Server share.
pub struct Matching {
    /// NOTE: tokio gives the places in the order of the questions, so the Machines take turns.
    places: Semaphore,
    /// Only one job at a time looks for its next part.
    choosing: tokio::sync::Mutex<()>,
    /// The packages of each part that has no result yet, for each version of the data.
    taken: Mutex<Taken>,
    released: Notify,
}

impl Default for Matching {
    fn default() -> Self {
        Self {
            places: Semaphore::new(PLACES),
            choosing: tokio::sync::Mutex::default(),
            taken: Mutex::default(),
            released: Notify::new(),
        }
    }
}

impl Matching {
    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(self: &Arc<Self>, version: Uuid, packages: Vec<Package>) -> Part {
        let keys = packages.iter().map(|one| (version, one.key()));
        self.taken().extend(keys);
        Part {
            version,
            packages,
            taken_in: Arc::clone(self),
        }
    }
}

/// Packages of one release that no other job takes, until this goes away.
struct Part {
    version: Uuid,
    packages: Vec<Package>,
    taken_in: Arc<Matching>,
}

impl Part {
    fn halves(mut self) -> [Self; 2] {
        let packages = self.packages.split_off(self.packages.len() / 2);
        let second = Self {
            version: self.version,
            packages,
            taken_in: Arc::clone(&self.taken_in),
        };
        [self, second]
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let mut taken = self.taken_in.taken();
        for package in &self.packages {
            taken.remove(&(self.version, package.key()));
        }
        drop(taken);
        self.taken_in.released.notify_waiters();
    }
}

enum Next {
    /// Each package has its result.
    Nothing,
    /// Other jobs have all that is missing.
    OfOthers,
    Part(Part),
}

/// A folder that goes away with its run, also when nobody waits for the run any more.
pub(super) struct Folder(pub(super) PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        // Else the next start of the Server removes it.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl VulnerabilityData {
    fn runs(&self) -> PathBuf {
        self.settings.folder.join("matching")
    }

    /// For the files of one run of Grype.
    pub(super) async fn new_folder(&self) -> Result<Folder, Error> {
        let folder = Folder(self.runs().join(Uuid::now_v7().to_string()));
        tokio::fs::create_dir_all(&folder.0).await?;
        Ok(folder)
    }

    /// Removes the files of each run that a crash left. Call it before the first match.
    pub async fn empty_matching(&self) -> Result<(), Error> {
        empty(&self.runs()).await
    }

    /// Ends when each package has a result for the active data. Without data it ends at once, because the next activation
    /// starts it again. An error is a failure of this Server, which says nothing about a package.
    pub async fn match_packages(
        &self,
        system: &System,
        packages: &[infra_protocol::Package],
    ) -> Result<(), Error> {
        let packages = packages.iter().map(|one| Package::new(system, one));
        let packages: BTreeMap<Key, Package> = packages.map(|one| (one.key(), one)).collect();
        // The rest of each part that failed. Each half waits in the line again, so that it cannot stop the other Machines.
        let mut halves: Vec<Part> = Vec::new();
        loop {
            // Nobody closes the places.
            let Ok(place) = self.matching.places.acquire().await else {
                return Ok(());
            };
            let Some(active) = self.usable().await? else {
                return Ok(());
            };
            halves.retain(|part| part.version == active.id);
            let part = if let Some(part) = halves.pop() {
                part
            } else {
                // NOTE: it listens before the question, so that no release is lost between the two.
                let mut released = pin!(self.matching.released.notified());
                released.as_mut().enable();
                match self.next_part(active.id, &packages).await? {
                    Next::Nothing => return Ok(()),
                    Next::OfOthers => {
                        drop(place);
                        released.await;
                        continue;
                    }
                    Next::Part(part) => part,
                }
            };
            match self.match_part(&active, &part.packages).await {
                Ok(Some(matched)) => {
                    let saved = self.save_results(part.version, &part.packages, &matched);
                    saved.await?;
                }
                Ok(None) => halves.extend(part.halves()),
                // Newer data removes the files of the older one, also below a run.
                Err(error) => match self.usable().await? {
                    Some(now) if now.id == active.id => return Err(error),
                    _ => {}
                },
            }
        }
    }

    /// The active version with its files.
    pub(super) async fn usable(&self) -> Result<Option<Active>, Error> {
        let Some(active) = self.active().await? else {
            return Ok(None);
        };
        let has_files = self.has_files(&active.checksum).await;
        Ok(has_files.then_some(active))
    }

    async fn next_part(
        &self,
        version: Uuid,
        packages: &BTreeMap<Key, Package>,
    ) -> Result<Next, Error> {
        let _choosing = self.matching.choosing.lock().await;
        // NOTE: before the question to the database. A part that ends between the two is then only left for the next turn.
        let taken = self.matching.taken().clone();
        let keys: Vec<_> = packages.keys().map(|key| &key[..]).collect();
        let done = self.with_result(version, &keys).await?;
        let missing = packages.iter().filter(|(key, _)| !done.contains(*key));
        let missing: Vec<_> = missing.collect();
        if missing.is_empty() {
            return Ok(Next::Nothing);
        }
        let free = missing
            .into_iter()
            .filter(|(key, _)| !taken.contains(&(version, **key)));
        let part = choose(free.map(|(_, package)| package));
        if part.is_empty() {
            return Ok(Next::OfOthers);
        }
        Ok(Next::Part(self.matching.take(version, part)))
    }

    /// `None` when Grype works, but not with these packages, and there is more than one.
    async fn match_part(
        &self,
        active: &Active,
        packages: &[Package],
    ) -> Result<Option<Matched>, Error> {
        let decided: Option<Vec<_>> = packages.iter().map(Package::decided).collect();
        if let Some(states) = decided {
            return Ok(Some(Matched::of(states)));
        }
        let Some(first) = packages.first() else {
            return Ok(Some(Matched::of(Vec::new())));
        };
        let error = match self.find(active, &first.release, packages).await {
            Ok(matched) => return Ok(Some(matched)),
            // The control packages need less space, so they would not show it.
            Err(Error::NoSpace) => return Err(Error::NoSpace),
            Err(error) => error.to_string(),
        };
        // NOTE: without the words of Grype after the first `:`, which can have the name of a package.
        let cause = error.split(':').next();
        let number = packages.len();
        tracing::warn!(cause, packages = number, "Grype failed for a part");
        // With an error here, Grype itself does not work, and nobody can say anything about the packages.
        self.find(active, &first.release, &[]).await?;
        Ok((number == 1).then(|| Matched::of(vec![State::MatchFailed])))
    }

    /// One run of Grype with a new folder for its files.
    async fn find(
        &self,
        active: &Active,
        release: &Release,
        packages: &[Package],
    ) -> Result<Matched, Error> {
        let folder = self.new_folder().await?;
        let grype = Grype {
            server: &self.server,
            program: &self.settings.grype,
            work: &folder.0,
            data: &self.files_of(&active.checksum),
        };
        let found = grype.find(release, packages).await?;
        Ok(Matched {
            is_release_ended: found.is_ended,
            states: match found.packages {
                Some(found) => found.into_iter().map(State::Assessed).collect(),
                None => vec![State::NoData; packages.len()],
            },
        })
    }
}

/// The next part of these packages: first the ones without a run of Grype, then many of one release, and last a few kernels,
/// so that most results come soon.
fn choose<'a>(free: impl Iterator<Item = &'a Package>) -> Vec<Package> {
    let (decided, rest): (Vec<_>, Vec<_>) = free.partition(|one| one.decided().is_some());
    if !decided.is_empty() {
        return decided.into_iter().cloned().collect();
    }
    let (kernels, others): (Vec<_>, Vec<_>) = rest.into_iter().partition(|one| one.is_kernel());
    let (group, most) = if others.is_empty() {
        (kernels, KERNELS_AT_ONCE)
    } else {
        (others, PACKAGES_AT_ONCE)
    };
    let release = group.first().map(|one| &one.release);
    let same = group.iter().filter(|one| Some(&one.release) == release);
    same.take(most).map(|one| (*one).clone()).collect()
}

#[cfg(test)]
mod tests;
