//! New data and a new report that wait together, with the real Grype: the data comes first with the last evaluated Inventory.

use std::time::{Duration, Instant};

use serde_json::Value;
use sqlx::query_scalar;
use tokio::time::sleep;

use super::data_changes::{NOT_EVALUATED, OTHER_ID};
use super::{FIXED, VULNERABLE, deb, openssl};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::pretend_source::Reply;
use crate::vulnerability_data::matching::JOBS_LIMIT;
use crate::vulnerability_data::reported::facts;
use crate::vulnerability_data::{Site, write_program};

const ID: &str = "CVE-2025-15467";
const ACTIVATED: &str = "SELECT count(*) FROM vulndata.data_versions";
/// The version of each change after the first one, by its checksum.
const DATA_OF_CHANGES: &str = "SELECT array_agg(DISTINCT data.checksum) FROM findings.changes AS change
    JOIN vulndata.data_versions AS data ON data.id = data_version_id WHERE machine_id = $1 AND cause = 'new_data'";

fn with_kernel(version: &str, kernel: &str) -> Value {
    let name = format!("linux-image-{kernel}-generic");
    let kernel = deb(&name, &format!("{kernel}.1"), "linux-signed");
    facts(
        ["ubuntu", "24.04"],
        &[&openssl(version)[..], &[kernel]].concat(),
        &[],
    )
}

#[tokio::test]
async fn container_new_data_comes_before_a_new_report() -> TestResult {
    let [older, newer, newest] = [3, 2, 1].map(|age| ago(days(age)));
    let older = Data::new(older?)?;
    let newer = Data::with_another_id(newer?, ID, "CVE-2098-15467")?;
    let newest = Data::with_another_id(newest?, ID, OTHER_ID)?;
    let mut site = Site::start("findings_data_first", &older).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let machine = web.machine();
    site.report_and_wait(&mut web, &with_kernel(VULNERABLE, "6.8.0-31"))
        .await?;
    let before = site.changes(machine).await?;
    assert_eq!(site.infra.database.number(NOT_EVALUATED).await?, 0);

    // The new report and the new data wait together.
    let files = site.data_folder().join("versions");
    std::fs::remove_dir_all(files.join(older.checksum()))?;
    site.report(&mut web, &with_kernel(FIXED, "6.8.0-88"))
        .await?;
    site.wait_for_jobs(JOBS_LIMIT).await?;
    assert_eq!(site.changes(machine).await?, before);
    assert_eq!(site.infra.database.number(NOT_EVALUATED).await?, 1);

    // The match with the evaluated Inventory waits, and then the newest data becomes active.
    let (waits, began) = (site.folder.join("waits"), site.folder.join("began"));
    std::fs::write(&waits, "")?;
    let script = format!(
        "case \"$(test -z \"$packages\" || cat \"$packages\")\" in *'{VULNERABLE}\"'*) echo > '{}'
        while test -e '{}'; do sleep 0.05; done;; esac",
        began.display(),
        waits.display()
    );
    write_program(&site.folder, &script)?;
    site.source.publish(&newer);
    assert_eq!(site.next_check().await?, "activated");
    // Another check comes only with another start, which also begins the job again.
    site.infra.stop_program()?;
    let _ = std::fs::remove_file(&began);
    site.source.reply(Reply::Waits, Reply::Waits);
    site.start_again_with(&[]).await?;
    let begin = Instant::now();
    while !began.exists() {
        assert!(begin.elapsed() < JOBS_LIMIT, "no match with the older one");
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(site.changes(machine).await?, before);
    site.source.publish(&newest);
    while site.infra.database.number(ACTIVATED).await? < 3 {
        assert!(begin.elapsed() < JOBS_LIMIT, "no newest data");
        sleep(Duration::from_millis(20)).await;
    }
    std::fs::remove_file(&waits)?;
    site.wait_for_jobs(JOBS_LIMIT).await?;

    // The withdrawn one is Closed and never Fixed. The new one was there, and the update fixed it with the ones of the kernel.
    let changes = site.changes(machine).await?;
    let expected = format!(
        "{before}; openssl: nothing to open, new_data, {OTHER_ID}; openssl: open to closed, new_data, {ID}; \
        linux: open to fixed, outside_infra, 28; openssl: open to fixed, outside_infra, {OTHER_ID}"
    );
    assert_eq!(changes, expected);
    assert_eq!(site.state_on(ID, machine).await?, "closed");
    assert_eq!(site.state_on(OTHER_ID, machine).await?, "fixed");
    let of_data = query_scalar(DATA_OF_CHANGES).bind(machine);
    let of_data: Vec<String> = of_data.fetch_one(&site.infra.database.pool).await?;
    assert_eq!(of_data, [newest.checksum()], "nothing of the newer data");
    // The page has the changes of one moment in the order of the steps, the newest first.
    let shown = site.changes_of(OTHER_ID).await?;
    assert_eq!(shown[0], "web-01 openssl: open to fixed, outside_infra");
    assert!(shown[1].starts_with("web-01 openssl: nothing to open, new_data of"));
    assert_eq!(site.infra.database.number(NOT_EVALUATED).await?, 0);
    site.stop().await
}
