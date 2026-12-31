//! The lists of Findings that many Machines share, each one with its SHA-256.

use std::collections::BTreeMap;

use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

use super::Error;
use super::finding::Finding;
use super::fix::Fix;
use crate::vulndata::Severity;

// A list can be there already, and `END_OLD` must not remove it before a row names it.
const HOLD: &str = "LOCK TABLE findings.lists IN SHARE ROW EXCLUSIVE MODE";
const IDS: &str = "SELECT digest, id FROM findings.lists WHERE digest = ANY ($1)";
const SAVE: &str = "INSERT INTO findings.lists (digest, findings)
    SELECT digest, list::jsonb FROM unnest($1::bytea[], $2::text[]) AS new (digest, list)
    RETURNING digest, id";
const END_OLD: &str = "DELETE FROM findings.lists AS list
    WHERE NOT EXISTS (SELECT FROM findings.findings WHERE list_id = list.id)
        AND NOT EXISTS (SELECT FROM findings.changes WHERE list_id = list.id)
        AND list.id NOT IN (SELECT (one ->> 'list_id')::bigint FROM findings.evaluations, jsonb_array_elements(updates) AS one
            WHERE one ->> 'list_id' IS NOT NULL)";

pub type Digest = Vec<u8>;

/// One Finding in a list. NOTE: the database keeps this, so a later field needs a default.
#[derive(Clone, Deserialize, Serialize)]
pub struct Entry {
    pub id: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_exploited: bool,
    pub fix: Fix,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub came_back: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_closed_by_data: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lacks_answer: bool,
    /// The packages of the row that have it. Empty when each one has it, so that other names of packages change no list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<usize>,
}

impl Entry {
    pub fn of(id: &str, finding: &Finding) -> Self {
        Self {
            id: id.to_owned(),
            severity: finding.severity,
            score: finding.score,
            is_exploited: finding.is_exploited,
            fix: finding.fix,
            came_back: finding.came_back,
            is_closed_by_data: finding.is_closed_by_data,
            lacks_answer: finding.lacks_answer,
            places: Vec::new(),
        }
    }
}

/// The lists of one evaluation, which are saved together.
#[derive(Default)]
pub struct Lists(BTreeMap<Digest, String>);

impl Lists {
    pub fn add(&mut self, entries: &[Entry]) -> Result<Digest, Error> {
        let list = serde_json::to_string(entries)
            .map_err(|_| Error::Database("a list is no JSON".to_owned()))?;
        let digest = digest(&SHA256, list.as_bytes()).as_ref().to_vec();
        self.0.insert(digest.clone(), list);
        Ok(digest)
    }

    /// Gives the ID of each list. No other evaluation saves one until the end of this transaction.
    pub async fn save(
        &self,
        connection: &mut PgConnection,
    ) -> Result<BTreeMap<Digest, i64>, Error> {
        if self.0.is_empty() {
            return Ok(BTreeMap::new());
        }
        sqlx::query(HOLD).execute(&mut *connection).await?;
        let digests: Vec<_> = self.0.keys().map(Vec::as_slice).collect();
        let known = sqlx::query_as(IDS).bind(digests);
        let known: Vec<(Digest, i64)> = known.fetch_all(&mut *connection).await?;
        let mut ids = BTreeMap::from_iter(known);
        let new = self
            .0
            .iter()
            .filter(|(digest, _)| !ids.contains_key(*digest));
        let (digests, lists): (Vec<_>, Vec<_>) = new
            .map(|(digest, list)| (digest.as_slice(), list.as_str()))
            .unzip();
        if !digests.is_empty() {
            let new = sqlx::query_as(SAVE).bind(digests).bind(lists);
            let new: Vec<(Digest, i64)> = new.fetch_all(connection).await?;
            ids.extend(new);
        }
        Ok(ids)
    }
}

/// The ID that `Lists::save` gave.
pub fn id_in(ids: &BTreeMap<Digest, i64>, digest: &Digest) -> Result<i64, Error> {
    let id = ids.get(digest).copied();
    id.ok_or_else(|| Error::Database("a list has no ID".to_owned()))
}

/// Removes each list that no Finding, no change and no update names.
pub async fn remove_old_lists(pool: &PgPool) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    sqlx::query(HOLD).execute(&mut *transaction).await?;
    sqlx::query(END_OLD).execute(&mut *transaction).await?;
    Ok(transaction.commit().await?)
}
