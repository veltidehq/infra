//! What is installed on this Machine, and which updates its package system offers.

mod apt;
mod dnf;
mod logs;
mod old_versions;
mod owners;
mod rpm;
mod snap;
mod version_lock;

use infra_protocol::{Fact, Package, Reason, Update};

use crate::program::Error;

pub use old_versions::{Uses, old_versions};
pub use snap::snaps;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageSystem {
    Dpkg,
    Rpm,
}

/// What the package system of this Machine knows.
pub struct Known {
    /// `None` for a system whose packages this Agent cannot read.
    pub system: Option<PackageSystem>,
    pub packages: Fact<Vec<Package>>,
    pub updates: Fact<Vec<Update>>,
    /// `None` also for `dnf`, whose lists have the time of a publication that can be weeks old.
    pub lists_published_at: Option<u64>,
    pub repository_version: Option<String>,
}

impl From<Error> for Reason {
    fn from(error: Error) -> Self {
        match error {
            Error::Absent => Self::UnsupportedSystem,
            Error::Failed => Self::Failed,
        }
    }
}

pub async fn installed() -> Known {
    let known = match apt::installed().await {
        Err(Reason::UnsupportedSystem) => rpm::installed().await,
        known => known,
    };
    known.unwrap_or_else(|reason| Known {
        system: None,
        packages: Fact::Unknown(reason),
        updates: Fact::Unknown(reason),
        lists_published_at: None,
        repository_version: None,
    })
}
