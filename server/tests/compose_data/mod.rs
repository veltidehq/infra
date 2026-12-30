//! The Vulnerability Data of the installation that `container_compose` starts, from a pretend source in its network.

use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::pretend_data::{Data, ago, days};
use crate::{TestResult, psql, server_log};

/// In the network of the Server: see compose.watch.yaml.
pub const DATA_SOURCE: &str = "http://127.0.0.1:9000/latest.json";
pub const DATA_FOLDER: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/compose-data");

/// Good data that is 30 days old, for the pretend source.
pub fn publish_data() -> TestResult {
    let data = Data::new(ago(days(30))?)?;
    let folder = Path::new(DATA_FOLDER);
    if folder.exists() {
        std::fs::remove_dir_all(folder)?;
    }
    std::fs::create_dir_all(folder)?;
    std::fs::write(folder.join("latest.json"), data.listing().to_string())?;
    std::fs::write(folder.join(&data.file), &data.archive)?;
    Ok(())
}

/// The whole way in the real image: its Grype works without a network of its own, also in a container that is read-only.
pub fn assert_data_is_active() -> TestResult {
    let begin = Instant::now();
    while psql("SELECT count(*) FROM vulndata.last_check")?.trim() == "0" {
        if begin.elapsed() > Duration::from_secs(60) {
            return Err("the first check of the data did not end".into());
        }
        sleep(Duration::from_millis(500));
    }
    let result = psql("SELECT result FROM vulndata.last_check")?;
    assert_eq!(result.trim(), "activated", "{}", server_log()?);
    Ok(())
}
