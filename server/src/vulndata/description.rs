//! What a vulnerability is, in the words of the active data: one run of Grype for each ID that a person opens, and the answers
//! that stay in memory.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::PathRejection;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::grype::Grype;
use super::versions::Active;
use super::{Error, VulnerabilityData};

// The web interface waits 5 s for an answer.
const ANSWER_LIMIT: Duration = Duration::from_secs(4);
const DATABASE_LIMIT: Duration = Duration::from_secs(2);
const LONGEST_ID: usize = 100;
/// The NVD needs 3,998 signs at most, and Oracle has a changelog with 131,000.
const LONGEST_TEXT: usize = 4_000;
/// ponytail: all go away when there are more, so it needs 16 MB at most. Then keep the ones that somebody opened last.
const MOST_KEPT: usize = 1_000;
/// The names of Grype. The first one with a text counts.
const SOURCES: [(&str, Source); 6] = [
    ("nvd", Source::Nvd),
    ("rhel", Source::RedHat),
    ("debian", Source::Debian),
    ("oracle", Source::Oracle),
    ("amazon", Source::Amazon),
    ("ubuntu", Source::Ubuntu),
];

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Nvd,
    RedHat,
    Debian,
    Oracle,
    Amazon,
    Ubuntu,
}

/// Text from the internet, so a page shows it only as text.
#[derive(Clone, Debug, PartialEq, Serialize)]
struct Description {
    text: String,
    source: Source,
    is_shortened: bool,
}

/// `None` when the data does not describe the vulnerability.
type Found = Option<Description>;

#[derive(Debug, Serialize)]
pub struct Answer {
    description: Found,
}

/// One vulnerability as one provider has it.
#[derive(Deserialize)]
struct Entry {
    id: String,
    provider: String,
    #[serde(default)]
    description: String,
}

/// What all requests of this Server share.
pub struct Descriptions {
    /// One run at a time, beside the places of a match, which can need many minutes.
    place: Arc<Semaphore>,
    kept: Mutex<Kept>,
}

impl Default for Descriptions {
    fn default() -> Self {
        Self {
            place: Arc::new(Semaphore::new(1)),
            kept: Mutex::default(),
        }
    }
}

/// The answers of one version of the data, by the ID.
#[derive(Default)]
struct Kept {
    checksum: String,
    answers: HashMap<String, Found>,
}

impl Kept {
    fn get(&self, checksum: &str, id: &str) -> Option<Found> {
        let answers = (self.checksum == checksum).then_some(&self.answers)?;
        answers.get(id).cloned()
    }

    fn keep(&mut self, checksum: &str, id: String, found: Found) {
        if self.checksum != checksum || self.answers.len() >= MOST_KEPT {
            checksum.clone_into(&mut self.checksum);
            self.answers.clear();
        }
        self.answers.insert(id, found);
    }
}

impl Descriptions {
    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether this can be the ID of a CVE or of an advisory. NOTE: the first sign is no `-`, so it is never an option of a program.
pub fn is_id(text: &str) -> bool {
    let is_sign = |sign: char| sign.is_ascii_alphanumeric() || "-:._".contains(sign);
    text.len() <= LONGEST_ID
        && text.starts_with(|sign: char| sign.is_ascii_alphanumeric())
        && text.chars().all(is_sign)
}

/// The text of the first source that has one for this ID.
fn choose(entries: &[Entry], id: &str) -> Found {
    SOURCES.into_iter().find_map(|(provider, source)| {
        let own = entries.iter().filter(|one| one.provider == provider);
        // Grype also gives advisories that only name this ID.
        let mut texts = own
            .filter(|one| one.id == id)
            .map(|one| one.description.trim());
        let text = texts.find(|text| !text.is_empty())?;
        let end = text.char_indices().nth(LONGEST_TEXT);
        Some(Description {
            text: end.map_or(text, |(end, _)| &text[..end]).to_owned(),
            source,
            is_shortened: end.is_some(),
        })
    })
}

fn read(said: &[u8], id: &str) -> Result<Found, Error> {
    let entries: Vec<Entry> = serde_json::from_slice(said)
        .map_err(|_| Error::Failed("a description is not readable".to_owned()))?;
    Ok(choose(&entries, id))
}

impl VulnerabilityData {
    async fn describe(&self, id: String) -> Result<Found, Error> {
        let no_data = || Error::Failed("there is no usable data for a description".to_owned());
        let active = timeout(DATABASE_LIMIT, self.usable()).await;
        let active = active.map_err(|_| Error::Database("no answer in time".to_owned()))?;
        let active = active?.ok_or_else(no_data)?;
        let kept = || self.descriptions.kept().get(&active.checksum, &id);
        if let Some(found) = kept() {
            return Ok(found);
        }
        let place = Arc::clone(&self.descriptions.place).acquire_owned().await;
        let place = place.map_err(|_| no_data())?;
        // Another request possibly asked for the same one.
        if let Some(found) = kept() {
            return Ok(found);
        }
        let own = self.clone();
        // A task of its own, so that it goes on when nobody waits any more, and the next try finds its answer.
        let run = tokio::spawn(async move {
            let _place = place;
            let found = own.run_for(&active, &id).await?;
            let mut kept = own.descriptions.kept();
            kept.keep(&active.checksum, id, found.clone());
            Ok(found)
        });
        run.await
            .map_err(|_| Error::Failed("the run for a description stopped".to_owned()))?
    }

    async fn run_for(&self, active: &Active, id: &str) -> Result<Found, Error> {
        let folder = self.new_folder().await?;
        let grype = Grype {
            server: &self.server,
            program: &self.settings.grype,
            work: &folder.0,
            data: &self.files_of(&active.checksum),
        };
        read(&grype.describe(id).await?, id)
    }
}

pub async fn description(
    data: &VulnerabilityData,
    id: Result<Path<String>, PathRejection>,
) -> Result<Json<Answer>, Error> {
    let id = id.ok().map(|Path(id)| id).filter(|id| is_id(id));
    let id = id.ok_or(Error::NoId)?;
    let found = timeout(ANSWER_LIMIT, data.describe(id)).await;
    let slow = |_| Error::Failed("a description needs more time".to_owned());
    let description = found.map_err(slow)??;
    Ok(Json(Answer { description }))
}

/// Without a description, and with one of each source.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let of = |source| Description {
        text: "A flaw".to_owned(),
        source,
        is_shortened: false,
    };
    let all = SOURCES.map(|(_, source)| Some(of(source)));
    let all = all.into_iter().chain([None]);
    all.map(|description| serde_json::json!(Answer { description }))
        .map(|answer| ("VulnerabilityDescription", answer))
        .collect()
}

#[cfg(test)]
mod tests;
