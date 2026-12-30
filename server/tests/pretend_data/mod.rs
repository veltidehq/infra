//! Small Vulnerability Data for the tests: the database of Grype with a few vulnerabilities, and with the time of the test.
//! NOTE: `make.py` took the rows of `vulnerability.db` from the data of 2026-12-30, and it names each vulnerability.

use std::path::Path;
use std::process::Command;

use aws_lc_rs::digest;
use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use uuid::Uuid;

use crate::TestResult;

const DATABASE: &[u8] = include_bytes!("vulnerability.db");
/// The time inside the database, one time and in this form. Another one of the same length is other data.
const TIME: &str = "2026-12-30 06:20:26";
const PACKAGE: &str = "openssl";

/// One version of the data, as its source has it.
#[derive(Clone)]
pub struct Data {
    pub published_at: Timestamp,
    /// With a `:`, as the source writes it.
    pub file: String,
    pub archive: Vec<u8>,
}

/// So long ago, in whole seconds.
pub fn ago(time: SignedDuration) -> TestResult<Timestamp> {
    Ok(Timestamp::from_second(
        (Timestamp::now() - time).as_second(),
    )?)
}

pub const fn days(number: i64) -> SignedDuration {
    SignedDuration::from_hours(24 * number)
}

impl Data {
    pub fn new(published_at: Timestamp) -> TestResult<Self> {
        let time = published_at.strftime("%Y-%m-%d %H:%M:%S").to_string();
        Self::with(published_at, &replaced(DATABASE, TIME, &time)?)
    }

    /// Good data in which Grype finds nothing for the package that has vulnerabilities.
    pub fn without_the_vulnerability(published_at: Timestamp) -> TestResult<Self> {
        let time = published_at.strftime("%Y-%m-%d %H:%M:%S").to_string();
        let database = replaced(DATABASE, TIME, &time)?;
        Self::with(published_at, &replaced(&database, PACKAGE, "opensss")?)
    }

    /// Good data that has the vulnerability of a kernel under another ID, so one is gone and another one is new.
    pub fn with_another_id(published_at: Timestamp, id: &str, new: &str) -> TestResult<Self> {
        let time = published_at.strftime("%Y-%m-%d %H:%M:%S").to_string();
        let database = replaced(DATABASE, TIME, &time)?;
        Self::with(published_at, &replaced(&database, id, new)?)
    }

    pub fn with(published_at: Timestamp, database: &[u8]) -> TestResult<Self> {
        Ok(Self {
            published_at,
            file: format!("vulnerability-db_v6.1.11_{published_at}_1.tar"),
            archive: archive_of(database)?,
        })
    }

    pub fn checksum(&self) -> String {
        let checksum = digest::digest(&digest::SHA256, &self.archive);
        checksum
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn listing(&self) -> serde_json::Value {
        json!({
            "status": "active",
            "schemaVersion": "v6.1.11",
            "built": self.published_at.to_string(),
            "path": self.file,
            "checksum": format!("sha256:{}", self.checksum()),
        })
    }
}

fn replaced(database: &[u8], text: &str, by: &str) -> TestResult<Vec<u8>> {
    assert_eq!(text.len(), by.len(), "each other length breaks the file");
    let mut database = database.to_vec();
    let mut found = 0;
    for place in 0..=database.len() - text.len() {
        let place = &mut database[place..place + text.len()];
        if place == text.as_bytes() {
            place.copy_from_slice(by.as_bytes());
            found += 1;
        }
    }
    if found == 0 {
        return Err(format!("the database has no {text}").into());
    }
    Ok(database)
}

fn archive_of(database: &[u8]) -> TestResult<Vec<u8>> {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("data-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&folder)?;
    std::fs::write(folder.join("vulnerability.db"), database)?;
    let output = Command::new("tar")
        .args(["-cf", "-", "vulnerability.db"])
        .current_dir(&folder)
        .output()?;
    std::fs::remove_dir_all(&folder)?;
    assert!(output.status.success(), "tar failed: {output:?}");
    Ok(output.stdout)
}
