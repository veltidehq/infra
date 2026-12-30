//! The versions of the data: their rows, the files of the active one, and the one step that makes a version active.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use tokio::fs;
use uuid::Uuid;

use super::{Error, VulnerabilityData};

/// Below the folder of a version, where Grype looks for it.
const DATABASE: &str = "6/vulnerability.db";

const ACTIVE: &str = "SELECT checksum,
        to_char(published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
    FROM vulndata.data_versions WHERE is_active";
const END_THE_OLDER_ONE: &str =
    "UPDATE vulndata.data_versions SET is_active = false WHERE is_active AND checksum <> $1";
// A version whose files were gone keeps its row, because results name the ID.
const ACTIVATE: &str = "INSERT INTO vulndata.data_versions AS version
        (id, checksum, published_at, is_active) VALUES ($1, $2, $3::timestamptz, true)
    ON CONFLICT (checksum) DO UPDATE SET is_active = true,
        activated_at = CASE WHEN version.is_active THEN version.activated_at ELSE now() END";
const SAVE_CHECK: &str = "INSERT INTO vulndata.last_check (ended_at, result) VALUES (now(), $1)
    ON CONFLICT ((true)) DO UPDATE SET ended_at = excluded.ended_at, result = excluded.result";

pub struct Active {
    pub checksum: String,
    pub published_at: Timestamp,
}

impl VulnerabilityData {
    pub(super) async fn active(&self) -> Result<Option<Active>, Error> {
        let row = sqlx::query_as(ACTIVE).fetch_optional(&self.pool).await?;
        let Some((checksum, published_at)) = row else {
            return Ok(None);
        };
        let published_at: String = published_at;
        let published_at = published_at.parse();
        Ok(Some(Active {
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
    fn files_of(&self, checksum: &str) -> PathBuf {
        self.settings.folder.join("versions").join(checksum)
    }

    pub(super) async fn has_files(&self, checksum: &str) -> bool {
        has_database(&self.files_of(checksum)).await
    }

    /// Removes the files of each version that is not active, and those of a check that stopped in the middle.
    pub(super) async fn remove_rest(&self, active: Option<&str>) -> Result<(), Error> {
        self.empty_work().await?;
        let versions = self.settings.folder.join("versions");
        fs::create_dir_all(&versions).await?;
        let mut folders = fs::read_dir(&versions).await?;
        while let Some(folder) = folders.next_entry().await? {
            let is_active = active.is_some_and(|active| folder.file_name() == active);
            if !is_active || !has_database(&folder.path()).await {
                fs::remove_dir_all(folder.path()).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn empty_work(&self) -> Result<(), Error> {
        match fs::remove_dir_all(self.work()).await {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        Ok(fs::create_dir_all(self.work()).await?)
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
        fs::File::open(files.join(DATABASE))
            .await?
            .sync_all()
            .await?;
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
        Ok(transaction.commit().await?)
    }

    pub(super) async fn save_check(&self, result: &str) -> Result<(), Error> {
        let check = sqlx::query(SAVE_CHECK).bind(result);
        check.execute(&self.pool).await?;
        Ok(())
    }
}

async fn has_database(folder: &Path) -> bool {
    let file = fs::metadata(folder.join(DATABASE)).await;
    file.is_ok_and(|file| file.is_file())
}
