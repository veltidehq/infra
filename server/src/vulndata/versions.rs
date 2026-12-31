//! The versions of the data: their rows, the files of the active one, and the one step that makes a version active.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use riverqueue::JobArgs;
use serde::{Deserialize, Serialize};
use sqlx::PgExecutor;
use tokio::fs;
use uuid::Uuid;

use super::{Error, VulnerabilityData};

/// What Grype needs below the folder of a version. It refuses the database without the other file.
const FILES: [&str; 2] = ["6/vulnerability.db", "6/import.json"];

const ACTIVE: &str = "SELECT id, checksum,
        to_char(published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
    FROM vulndata.data_versions WHERE is_active";
const PUBLISHED: &str = "SELECT id,
        to_char(published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
    FROM vulndata.data_versions WHERE id = ANY ($1)";
const END_THE_OLDER_ONE: &str =
    "UPDATE vulndata.data_versions SET is_active = false WHERE is_active AND checksum <> $1";
// A version whose files were gone keeps its row, because results name the ID.
const ACTIVATE: &str = "INSERT INTO vulndata.data_versions AS version
        (id, checksum, published_at, is_active) VALUES ($1, $2, $3::timestamptz, true)
    ON CONFLICT (checksum) DO UPDATE SET is_active = true,
        activated_at = CASE WHEN version.is_active THEN version.activated_at ELSE now() END";
const SAVE_CHECK: &str = "INSERT INTO vulndata.last_check (ended_at, result) VALUES (now(), $1)
    ON CONFLICT ((true)) DO UPDATE SET ended_at = excluded.ended_at, result = excluded.result";

/// The job after each activation, and at each start of the Server: a Machine can still wait for its match.
#[derive(Clone, Debug, Deserialize, JobArgs, Serialize)]
#[river(kind = "data_activated")]
pub struct DataActivated {}

pub struct Active {
    pub id: Uuid,
    pub checksum: String,
    pub published_at: Timestamp,
}

/// When the source published each of these versions, also one that is not active any more.
pub async fn publication_times(
    database: impl PgExecutor<'_>,
    versions: &[Uuid],
) -> Result<HashMap<Uuid, String>, Error> {
    let times = sqlx::query_as(PUBLISHED).bind(versions);
    let times: Vec<(Uuid, String)> = times.fetch_all(database).await?;
    Ok(times.into_iter().collect())
}

impl VulnerabilityData {
    pub(super) async fn active(&self) -> Result<Option<Active>, Error> {
        let row = sqlx::query_as(ACTIVE).fetch_optional(&self.pool).await?;
        let Some((id, checksum, published_at)) = row else {
            return Ok(None);
        };
        let published_at: String = published_at;
        let published_at = published_at.parse();
        Ok(Some(Active {
            id,
            checksum,
            published_at: published_at
                .map_err(|_| Error::Database("a time is not readable".to_owned()))?,
        }))
    }

    /// For the files of a check that did not end yet.
    pub(super) fn work(&self) -> PathBuf {
        self.settings.folder.join("work")
    }

    /// NOTE: `checksum` has only hexadecimal digits, so it is one name and no path.
    pub(super) fn files_of(&self, checksum: &str) -> PathBuf {
        self.settings.folder.join("versions").join(checksum)
    }

    pub(super) async fn has_files(&self, checksum: &str) -> bool {
        has_all_files(&self.files_of(checksum)).await
    }

    /// Removes the files of each version that is not active, and those of a check that stopped in the middle.
    pub(super) async fn remove_rest(&self, active: Option<&str>) -> Result<(), Error> {
        self.empty_work().await?;
        let versions = self.settings.folder.join("versions");
        fs::create_dir_all(&versions).await?;
        let mut folders = fs::read_dir(&versions).await?;
        while let Some(folder) = folders.next_entry().await? {
            let is_active = active.is_some_and(|active| folder.file_name() == active);
            if is_active && has_all_files(&folder.path()).await {
                continue;
            }
            // Something else can put a file here, and it must not stop each check.
            if folder.file_type().await?.is_dir() {
                fs::remove_dir_all(folder.path()).await?;
            } else {
                fs::remove_file(folder.path()).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn empty_work(&self) -> Result<(), Error> {
        empty(&self.work()).await
    }

    /// The only place that makes data active, for each way to it. `files` is a folder of `work` that Grype proved.
    /// The files are at their place before the commit, so that the row never names files that did not arrive.
    pub(super) async fn activate(
        &self,
        files: &Path,
        checksum: &str,
        published_at: Timestamp,
    ) -> Result<(), Error> {
        // Else a crash of the computer can leave an active version with a part of its files.
        for file in FILES.into_iter().chain(["6"]) {
            fs::File::open(files.join(file)).await?.sync_all().await?;
        }
        let place = self.files_of(checksum);
        fs::rename(files, &place).await?;
        if let Some(parent) = place.parent() {
            fs::File::open(parent).await?.sync_all().await?;
        }
        let mut transaction = self.pool.begin().await?;
        let end = sqlx::query(END_THE_OLDER_ONE).bind(checksum);
        end.execute(&mut *transaction).await?;
        let activation = sqlx::query(ACTIVATE).bind(Uuid::now_v7()).bind(checksum);
        let activation = activation.bind(published_at.to_string());
        activation.execute(&mut *transaction).await?;
        let next = self.jobs.insert(DataActivated {});
        next.tx(&mut transaction).await?;
        transaction.commit().await?;
        // The History has no entry for it, so only this line says when each version came.
        tracing::info!(checksum, %published_at, "new Vulnerability Data is active");
        Ok(())
    }

    pub(super) async fn save_check(&self, result: &str) -> Result<(), Error> {
        let check = sqlx::query(SAVE_CHECK).bind(result);
        check.execute(&self.pool).await?;
        Ok(())
    }
}

/// Makes a new folder in the place of this one.
pub(super) async fn empty(folder: &Path) -> Result<(), Error> {
    match fs::remove_dir_all(folder).await {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    Ok(fs::create_dir_all(folder).await?)
}

async fn has_all_files(folder: &Path) -> bool {
    for file in FILES {
        let file = fs::metadata(folder.join(file)).await;
        if !file.is_ok_and(|file| file.is_file()) {
            return false;
        }
    }
    true
}
