//! One check of the source, from the listing to the activation, and the loop that repeats it.

use std::convert::Infallible;
use std::path::Path;
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use axum::http::StatusCode;
use jiff::Timestamp;
use tokio::fs::File;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::time::{sleep, timeout};
use url::Url;

use super::grype::Grype;
use super::listing::{self, Listing};
use super::{Error, VulnerabilityData};
use crate::outbound::Response;

const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// After a source that did not answer, so that a first start without a network does not wait an hour.
const RETRY_INTERVAL: Duration = Duration::from_secs(10 * 60);

const LISTING_LIMIT: Limit = Limit {
    time: Duration::from_secs(30),
    size: 64 << 10,
};
const ARCHIVE_LIMIT: Limit = Limit {
    time: Duration::from_secs(60 * 60),
    size: 2 << 30,
};

struct Limit {
    time: Duration,
    /// In bytes.
    size: u64,
}

/// A check that ended well.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Checked {
    Activated,
    Current,
}

fn word_of(result: &Result<Checked, Error>) -> &'static str {
    match result {
        Ok(Checked::Activated) => "activated",
        Ok(Checked::Current) => "current",
        Err(error) => error.word(),
    }
}

fn wait_after(result: &Result<Checked, Error>) -> Duration {
    match result {
        Err(Error::Unreachable) => RETRY_INTERVAL,
        _ => CHECK_INTERVAL,
    }
}

async fn repeat(check: impl AsyncFn() -> Result<Checked, Error>) -> Infallible {
    loop {
        let result = check().await;
        sleep(wait_after(&result)).await;
    }
}

impl VulnerabilityData {
    /// Checks the source at once and then again and again, until the program ends.
    pub async fn keep_current(&self) -> Infallible {
        repeat(async || {
            let result = self.check().await;
            self.end_check(&result).await;
            result
        })
        .await
    }

    async fn end_check(&self, result: &Result<Checked, Error>) {
        let word = word_of(result);
        match result {
            Ok(_) => tracing::info!(result = word, "a check of the Vulnerability Data ended"),
            Err(error) => {
                tracing::warn!(result = word, cause = %error, "a check of the Vulnerability Data gave no data");
            }
        }
        // No part of a check stays, for example after a full disk.
        if let Err(error) = self.empty_work().await {
            tracing::warn!(cause = %error, "the files of a check are still there");
        }
        if let Err(error) = self.save_check(word).await {
            tracing::warn!(cause = %error, "the result of a check is not saved");
        }
    }

    async fn check(&self) -> Result<Checked, Error> {
        let active = self.active().await?;
        let checksum = active.as_ref().map(|active| active.checksum.as_str());
        self.remove_rest(checksum).await?;

        let listing = listing::read(&self.load_listing().await?)?;
        let published_at = active.as_ref().map(|active| active.published_at);
        listing::judge(&listing, Timestamp::now(), published_at)?;
        if checksum == Some(&listing.checksum) && self.has_files(&listing.checksum).await {
            return Ok(Checked::Current);
        }

        let archive = self.work().join(format!("archive{}", listing.kind));
        let source = address_of(&self.settings.source, &listing.file);
        self.load_archive(&source, &archive, &listing).await?;
        self.take(&archive, &listing).await?;
        if let Err(error) = self.remove_rest(Some(&listing.checksum)).await {
            // The next check tries it again, and the new data is active already.
            tracing::warn!(cause = %error, "the files of the older data are still there");
        }
        Ok(Checked::Activated)
    }

    /// From a file with the correct checksum to active data.
    async fn take(&self, archive: &Path, listing: &Listing) -> Result<(), Error> {
        let work = self.work();
        let files = work.join("new");
        tokio::fs::create_dir(&files).await?;
        let grype = Grype {
            server: &self.server,
            program: &self.settings.grype,
            work: &work,
            data: &files,
        };
        grype.import(archive).await?;
        tokio::fs::remove_file(archive).await?;
        grype.prove(listing.published_at).await?;
        self.activate(&files, &listing.checksum, listing.published_at)
            .await
    }

    async fn load_listing(&self) -> Result<Vec<u8>, Error> {
        let load = async {
            let mut answer = self.open(&self.settings.source).await?;
            let mut text = Vec::new();
            while let Some(part) = answer.chunk().await? {
                text.extend_from_slice(&part);
                if text.len() as u64 > LISTING_LIMIT.size {
                    return Err(Error::Incomplete("no listing, but a larger file"));
                }
            }
            Ok(text)
        };
        let loaded = timeout(LISTING_LIMIT.time, load).await;
        loaded.map_err(|_| Error::Unreachable)?
    }

    /// Writes the file and compares its checksum. NOTE: nothing may open the file when this fails.
    async fn load_archive(
        &self,
        source: &Url,
        archive: &Path,
        listing: &Listing,
    ) -> Result<(), Error> {
        let load = async {
            let mut answer = self.open(source).await?;
            let too_large = || Error::Failed("the file of the source is too large".to_owned());
            if answer
                .length()
                .is_some_and(|size| size > ARCHIVE_LIMIT.size)
            {
                return Err(too_large());
            }
            let mut file = BufWriter::with_capacity(1 << 20, File::create(archive).await?);
            let (mut checksum, mut size) = (Context::new(&SHA256), 0);
            while let Some(part) = answer.chunk().await? {
                size += part.len() as u64;
                if size > ARCHIVE_LIMIT.size {
                    return Err(too_large());
                }
                checksum.update(&part);
                file.write_all(&part).await?;
            }
            file.flush().await?;
            Ok(checksum.finish())
        };
        let loaded = timeout(ARCHIVE_LIMIT.time, load).await;
        let checksum = loaded.map_err(|_| Error::Unreachable)??;
        let digits: String = checksum
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if digits == listing.checksum {
            Ok(())
        } else {
            Err(Error::WrongChecksum)
        }
    }

    async fn open(&self, address: &Url) -> Result<Response, Error> {
        let answer = self.outbound.get(address).await?;
        match answer.status() {
            status if status.is_success() => Ok(answer),
            StatusCode::NOT_FOUND | StatusCode::GONE => {
                Err(Error::Incomplete("a file is not there"))
            }
            status => {
                tracing::warn!(status = status.as_u16(), "the source refused a request");
                Err(Error::Unreachable)
            }
        }
    }
}

/// The file in the folder of the listing. NOTE: not `Url::join`, for which a name with a `:` is another address.
fn address_of(listing: &Url, file: &str) -> Url {
    let mut address = listing.clone();
    if let Ok(mut path) = address.path_segments_mut() {
        path.pop().push(file);
    }
    address
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::time::Instant;

    use super::*;

    #[test]
    fn only_a_source_that_did_not_answer_is_asked_again_soon() {
        assert_eq!(wait_after(&Err(Error::Unreachable)).as_secs(), 600);
        for result in [
            Ok(Checked::Activated),
            Ok(Checked::Current),
            Err(Error::WrongChecksum),
            Err(Error::Failed(String::new())),
        ] {
            assert_eq!(wait_after(&result).as_secs(), 3600, "{result:?}");
        }
    }

    /// The clock of the test goes on by itself while nothing happens.
    #[tokio::test(start_paused = true)]
    async fn a_check_comes_again_and_again_and_sooner_without_an_answer() {
        let begin = Instant::now();
        let times = Mutex::new(Vec::new());
        let check = async || {
            let mut times = times.lock().unwrap();
            times.push(begin.elapsed().as_secs());
            match times.len() {
                1 => Err(Error::Unreachable),
                2 => Err(Error::WrongChecksum),
                _ => Ok(Checked::Current),
            }
        };
        let ends = timeout(Duration::from_secs(8000), repeat(check)).await;
        assert!(ends.is_err());
        assert_eq!(*times.lock().unwrap(), [0, 600, 4200, 7800]);
    }

    #[test]
    fn the_file_is_beside_the_listing() {
        let listing = "https://data.example/databases/v6/latest.json";
        let address = address_of(
            &listing.parse().unwrap(),
            "db_v6_2026-12-30T00:19:51Z.tar.zst",
        );
        let expected = "https://data.example/databases/v6/db_v6_2026-12-30T00:19:51Z.tar.zst";
        assert_eq!(address.as_str(), expected);
    }
}
