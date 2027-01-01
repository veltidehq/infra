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
/// What the data says about the vulnerability of openssl in Ubuntu 24.04, with other data of the same length.
/// NOTE: the last two are the row of the exploited vulnerability of the kernel and its index, with the numbers after the text.
const OTHER_VALUES: [(&[u8], &[u8]); 4] = [
    (
        br#"security/CVE-2025-15467"}],"severities":[{"scheme":"CHMLN","value":"medium""#,
        br#"security/CVE-2025-15467"}],"severities":[{"scheme":"CHMLN","value":"high"  "#,
    ),
    (
        br#""version":"3.0.13-0ubuntu3.7","state":"fixed","detail":{"available":{"date":"2026-01-27","kind":"advisory""#,
        br#""version":"3.0.13-0ubuntu3.7","state":"wont-fix","detail":{"available":{"date":"2026-01-27","kind":"advis""#,
    ),
    (b"CVE-2024-53104$D+", b"CVE-2025-15467$D+"),
    (b"CVE-2024-53104\x05P", b"CVE-2025-15467\x05P"),
];
/// The highest CVSS score and a lower one, also of the same vulnerability.
const SCORES: [&str; 2] = ["C:H/I:H/A:H", "C:L/I:L/A:L"];
const FIXED_IN: [&str; 2] = ["\"< 3.0.13-0ubuntu3.7\"", "\"< 3.0.13-0ubuntu3.9\""];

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
        Self::with(
            published_at,
            &replaced(DATABASE, TIME, &time_in(published_at))?,
        )
    }

    /// Good data in which Grype finds nothing for the package that has vulnerabilities.
    pub fn without_the_vulnerability(published_at: Timestamp) -> TestResult<Self> {
        let database = replaced(DATABASE, TIME, &time_in(published_at))?;
        Self::with(published_at, &replaced(&database, PACKAGE, "opensss")?)
    }

    /// Good data that has the vulnerability of a kernel under another ID, so one is gone and another one is new.
    pub fn with_another_id(published_at: Timestamp, id: &str, new: &str) -> TestResult<Self> {
        let database = replaced(DATABASE, TIME, &time_in(published_at))?;
        Self::with(published_at, &replaced(&database, id, new)?)
    }

    /// Good data in which the vulnerability of openssl in Ubuntu 24.04 is High and exploited, and the vendor will not fix it.
    pub fn with_other_values(published_at: Timestamp) -> TestResult<Self> {
        Self::with_values(published_at, &OTHER_VALUES)
    }

    /// Only High after Medium.
    pub fn with_a_higher_severity(published_at: Timestamp) -> TestResult<Self> {
        Self::with_values(published_at, &OTHER_VALUES[..1])
    }

    /// Only exploited, and so is no vulnerability of the kernel any more.
    pub fn with_an_exploited_one(published_at: Timestamp) -> TestResult<Self> {
        Self::with_values(published_at, &OTHER_VALUES[2..])
    }

    pub fn with_lower_scores(published_at: Timestamp) -> TestResult<Self> {
        let database = replaced(DATABASE, TIME, &time_in(published_at))?;
        Self::with(published_at, &replaced(&database, SCORES[0], SCORES[1])?)
    }

    fn with_values(published_at: Timestamp, values: &[(&[u8], &[u8])]) -> TestResult<Self> {
        let mut database = replaced(DATABASE, TIME, &time_in(published_at))?;
        for (value, other) in values {
            database = replaced_bytes(&database, value, other)?;
        }
        Self::with(published_at, &database)
    }

    /// Good data that says of the version with the fix of openssl that it has the vulnerability too.
    pub fn with_a_later_fix(published_at: Timestamp) -> TestResult<Self> {
        let database = replaced(DATABASE, TIME, &time_in(published_at))?;
        Self::with(
            published_at,
            &replaced(&database, FIXED_IN[0], FIXED_IN[1])?,
        )
    }

    pub fn with(published_at: Timestamp, database: &[u8]) -> TestResult<Self> {
        Ok(Self {
            published_at,
            file: format!("vulnerability-db_v6.1.11_{published_at}_1.tar"),
            archive: archive_of(database)?,
        })
    }

    /// The same content as another version, for a compressed file of the real source: Zstandard skips the frame at the end.
    pub fn with_another_checksum(&self) -> Self {
        const SKIPPED: [u8; 8] = [0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0];
        Self {
            archive: [&self.archive[..], &SKIPPED].concat(),
            ..self.clone()
        }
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

fn time_in(published_at: Timestamp) -> String {
    published_at.strftime("%Y-%m-%d %H:%M:%S").to_string()
}

fn replaced(database: &[u8], text: &str, by: &str) -> TestResult<Vec<u8>> {
    replaced_bytes(database, text.as_bytes(), by.as_bytes())
}

fn replaced_bytes(database: &[u8], text: &[u8], by: &[u8]) -> TestResult<Vec<u8>> {
    assert_eq!(text.len(), by.len(), "each other length breaks the file");
    let mut database = database.to_vec();
    let mut found = 0;
    for place in 0..=database.len() - text.len() {
        let place = &mut database[place..place + text.len()];
        if place == text {
            place.copy_from_slice(by);
            found += 1;
        }
    }
    if found == 0 {
        return Err(format!("the database has no {}", text.escape_ascii()).into());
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
