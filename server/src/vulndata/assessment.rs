//! The saved results of the packages of one Machine for the active data, from which `findings` makes its Findings.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use infra_protocol::System;
use sqlx::types::Json;
use uuid::Uuid;

use super::found::Vulnerability;
use super::package::{Package, SourceInData};
use super::{Error, VulnerabilityData};

const ACTIVE: &str = "SELECT id FROM vulndata.data_versions WHERE is_active";
const RESULTS: &str = "SELECT package.key, result.state, result.vulnerability_set_id
    FROM vulndata.packages AS package JOIN vulndata.results AS result ON result.package_id = package.id
    WHERE result.data_version_id = $1 AND package.key = ANY ($2)";
const SETS: &str =
    "SELECT id, vulnerabilities FROM vulndata.vulnerability_sets WHERE id = ANY ($1)";
const ENDED: &str = "SELECT EXISTS (SELECT FROM vulndata.ended_releases
    WHERE data_version_id = $1 AND release = ANY ($2))";

/// What the data says about one package.
#[derive(Clone, Debug, PartialEq)]
pub enum PackageAnswer {
    /// In the order of the IDs. Many packages share one list, because the one of a kernel has several megabytes.
    Assessed(Arc<Vec<Vulnerability>>),
    NoData,
    MatchFailed,
}

pub struct Assessment {
    /// `None` when Infra has no data. Then each package has the answer `NoData`.
    pub data_version: Option<Uuid>,
    /// The vendor gives no more security updates to this Machine. `None` when no package says it.
    pub is_release_ended: Option<bool>,
    /// One for each package, in the same order.
    pub answers: Vec<PackageAnswer>,
}

pub fn source_in_data(system: &System, package: &infra_protocol::Package) -> SourceInData {
    Package::new(system, package).source()
}

impl VulnerabilityData {
    /// `None` when a package has no result yet, for example because newer data came or the files of the data are lost.
    pub async fn assessment(
        &self,
        system: &System,
        packages: &[infra_protocol::Package],
    ) -> Result<Option<Assessment>, Error> {
        let active = sqlx::query_scalar(ACTIVE).fetch_optional(&self.pool);
        let Some(version): Option<Uuid> = active.await? else {
            return Ok(Some(Assessment {
                data_version: None,
                is_release_ended: None,
                answers: vec![PackageAnswer::NoData; packages.len()],
            }));
        };
        let packages: Vec<_> = packages
            .iter()
            .map(|one| Package::new(system, one))
            .collect();
        let keys: Vec<_> = packages.iter().map(|one| one.key().to_vec()).collect();
        let rows = sqlx::query_as(RESULTS).bind(version).bind(&keys);
        let rows: Vec<(Vec<u8>, String, Option<i64>)> = rows.fetch_all(&self.pool).await?;
        let sets: BTreeSet<_> = rows.iter().filter_map(|(_, _, set)| *set).collect();
        let sets = sqlx::query_as(SETS).bind(Vec::from_iter(sets));
        let sets: Vec<(i64, Json<Vec<Vulnerability>>)> = sets.fetch_all(&self.pool).await?;
        let sets: BTreeMap<_, _> = sets
            .into_iter()
            .map(|(id, Json(list))| (id, Arc::new(list)))
            .collect();
        let answers = rows.into_iter().filter_map(|(key, state, set)| {
            let answer = match (&*state, set) {
                ("assessed", Some(set)) => PackageAnswer::Assessed(Arc::clone(sets.get(&set)?)),
                ("no_data", _) => PackageAnswer::NoData,
                ("match_failed", _) => PackageAnswer::MatchFailed,
                _ => return None,
            };
            Some((key, answer))
        });
        let answers: BTreeMap<_, _> = answers.collect();
        let answers = keys.iter().map(|key| answers.get(key).cloned());
        let Some(answers) = answers.collect() else {
            return Ok(None);
        };
        Ok(Some(Assessment {
            data_version: Some(version),
            is_release_ended: self.is_release_ended(version, &packages).await?,
            answers,
        }))
    }

    /// NOTE: Grype also calls a release ended that still has a channel with extended updates.
    async fn is_release_ended(
        &self,
        version: Uuid,
        packages: &[Package],
    ) -> Result<Option<bool>, Error> {
        if packages.is_empty() {
            return Ok(None);
        }
        if packages
            .iter()
            .any(|one| one.release.has_extended_updates())
        {
            return Ok(Some(false));
        }
        let releases: BTreeSet<_> = packages.iter().map(|one| one.release.text()).collect();
        let ended = sqlx::query_scalar(ENDED)
            .bind(version)
            .bind(Vec::from_iter(releases));
        Ok(Some(ended.fetch_one(&self.pool).await?))
    }
}
