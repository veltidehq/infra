//! The rows of the results: which packages have one for a version of the data, their one save, and the end of the old ones.

use std::collections::BTreeSet;

use aws_lc_rs::digest::{SHA256, digest};
use uuid::Uuid;

use super::found::State;
use super::package::{Key, Package};
use super::{Error, VulnerabilityData};

const WITH_RESULT: &str = "SELECT package.key FROM vulndata.packages AS package
    JOIN vulndata.results AS result ON result.package_id = package.id
    WHERE result.data_version_id = $1 AND package.key = ANY ($2)";
// A set or a package can be there already, and `END_OLD_SETS` must not remove it before its result is there.
const HOLD: &str = "LOCK TABLE vulndata.packages IN SHARE ROW EXCLUSIVE MODE";
const SAVE_PACKAGES: &str = "INSERT INTO vulndata.packages
        (key, release, name, version, architecture, source, source_version, module_stream)
    SELECT * FROM unnest($1::bytea[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])
    ON CONFLICT DO NOTHING";
const SAVE_SETS: &str = "INSERT INTO vulndata.vulnerability_sets (digest, vulnerabilities)
    SELECT digest, list::jsonb FROM unnest($1::bytea[], $2::text[]) AS new (digest, list)
    ON CONFLICT DO NOTHING";
const SAVE_RESULTS: &str = "INSERT INTO vulndata.results
        (package_id, data_version_id, state, vulnerability_set_id)
    SELECT package.id, $1, new.state, list.id
    FROM unnest($2::bytea[], $3::text[], $4::bytea[]) AS new (key, state, digest)
    JOIN vulndata.packages AS package ON package.key = new.key
    LEFT JOIN vulndata.vulnerability_sets AS list ON list.digest = new.digest
    ON CONFLICT DO NOTHING";

const SAVE_ENDED_RELEASE: &str = "INSERT INTO vulndata.ended_releases (release, data_version_id)
    VALUES ($1, $2) ON CONFLICT DO NOTHING";

// The version before the active one stays, so that somebody can compare the two.
const END_OLD_RESULTS: &str = "DELETE FROM vulndata.results WHERE data_version_id NOT IN (
        SELECT id FROM vulndata.data_versions ORDER BY is_active DESC, activated_at DESC LIMIT 2)";
const END_OLD_RELEASES: &str = "DELETE FROM vulndata.ended_releases WHERE data_version_id NOT IN (
        SELECT id FROM vulndata.data_versions ORDER BY is_active DESC, activated_at DESC LIMIT 2)";
const END_OLD_SETS: &str = "DELETE FROM vulndata.vulnerability_sets AS list
    WHERE NOT EXISTS (SELECT FROM vulndata.results WHERE vulnerability_set_id = list.id)";
const END_OLD_PACKAGES: &str = "DELETE FROM vulndata.packages AS package
    WHERE NOT EXISTS (SELECT FROM vulndata.results WHERE package_id = package.id)";

/// The answer for the packages of one part, which all have one release when Grype ran.
pub struct Matched {
    pub is_release_ended: bool,
    /// One for each package, in the same order.
    pub states: Vec<State>,
}

impl Matched {
    /// Without a run of Grype, nobody knows more about the release.
    pub fn of(states: Vec<State>) -> Self {
        Self {
            is_release_ended: false,
            states,
        }
    }
}

impl State {
    fn word(&self) -> &'static str {
        match self {
            Self::Assessed(_) => "assessed",
            Self::NoData => "no_data",
            Self::MatchFailed => "match_failed",
        }
    }

    /// The list as JSON, with its SHA-256.
    fn set(&self) -> Result<Option<(Vec<u8>, String)>, Error> {
        let Self::Assessed(vulnerabilities) = self else {
            return Ok(None);
        };
        let list = serde_json::to_string(vulnerabilities)
            .map_err(|_| Error::Failed("a result is no JSON".to_owned()))?;
        let digest = digest(&SHA256, list.as_bytes());
        Ok(Some((digest.as_ref().to_vec(), list)))
    }
}

impl VulnerabilityData {
    /// The keys of these packages that have a result for this version of the data.
    pub(super) async fn with_result(
        &self,
        version: Uuid,
        keys: &[&[u8]],
    ) -> Result<BTreeSet<Key>, Error> {
        let found = sqlx::query_scalar(WITH_RESULT).bind(version).bind(keys);
        let found: Vec<Vec<u8>> = found.fetch_all(&self.pool).await?;
        Ok(found
            .iter()
            .filter_map(|key| key[..].try_into().ok())
            .collect())
    }

    /// Saves all of them or none. A result that is there already stays.
    pub(super) async fn save_results(
        &self,
        version: Uuid,
        packages: &[Package],
        Matched {
            is_release_ended,
            states,
        }: &Matched,
    ) -> Result<(), Error> {
        let keys: Vec<_> = packages.iter().map(|one| one.key().to_vec()).collect();
        let column =
            |text: fn(&Package) -> &str| -> Vec<&str> { packages.iter().map(text).collect() };
        let releases: Vec<_> = packages.iter().map(|one| one.release.text()).collect();
        let streams: Vec<_> = packages
            .iter()
            .map(|one| one.module_stream.as_deref())
            .collect();
        let sets = states.iter().map(State::set);
        let sets = sets.collect::<Result<Vec<_>, _>>()?;
        let digests: Vec<_> = sets
            .iter()
            .map(|set| set.as_ref().map(|(digest, _)| digest.as_slice()))
            .collect();
        let (new, lists): (Vec<_>, Vec<_>) = sets
            .iter()
            .flatten()
            .map(|(digest, list)| (digest.as_slice(), list.as_str()))
            .unzip();
        let words: Vec<_> = states.iter().map(State::word).collect();

        let mut transaction = self.pool.begin().await?;
        sqlx::query(HOLD).execute(&mut *transaction).await?;
        sqlx::query(SAVE_PACKAGES)
            .bind(&keys)
            .bind(&releases)
            .bind(column(|one| &one.name))
            .bind(column(|one| &one.version))
            .bind(column(|one| &one.architecture))
            .bind(column(|one| &one.source))
            .bind(column(|one| &one.source_version))
            .bind(streams)
            .execute(&mut *transaction)
            .await?;
        let save_sets = sqlx::query(SAVE_SETS).bind(new).bind(lists);
        save_sets.execute(&mut *transaction).await?;
        let save_results = sqlx::query(SAVE_RESULTS).bind(version).bind(&keys);
        let save_results = save_results.bind(words).bind(digests);
        save_results.execute(&mut *transaction).await?;
        if let Some(release) = releases.first().filter(|_| *is_release_ended) {
            let save = sqlx::query(SAVE_ENDED_RELEASE).bind(release).bind(version);
            save.execute(&mut *transaction).await?;
        }
        Ok(transaction.commit().await?)
    }

    /// Removes the results of each version of the data before the last two.
    pub async fn remove_old_results(&self) -> Result<(), Error> {
        let mut transaction = self.pool.begin().await?;
        for statement in [
            HOLD,
            END_OLD_RESULTS,
            END_OLD_RELEASES,
            END_OLD_SETS,
            END_OLD_PACKAGES,
        ] {
            sqlx::query(statement).execute(&mut *transaction).await?;
        }
        Ok(transaction.commit().await?)
    }
}
