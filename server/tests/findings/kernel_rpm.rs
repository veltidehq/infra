//! The kernels of the RHEL family with the real Grype.

use serde_json::{Value, json};

use super::kernel::{LAST, of_kernel};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::reported::{facts, package, with};

/// The packages of an `rpm` kernel have one name for all versions, and the version of the running one is in `uname -r`.
#[tokio::test]
async fn container_an_old_kernel_of_the_rhel_family_needs_a_reboot() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_rpm_kernel", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let (old, new) = ("5.14.0-427.13.1.el9_4", "5.14.0-611.5.1.el9_7");
    let vendor = "Rocky Enterprise Software Foundation";
    let of_version = |version: &str| {
        ["kernel", "kernel-core", "kernel-modules-core"].map(|name| {
            let one = package(name, version, ["kernel", version], vendor);
            with(one, "architecture", json!("x86_64"))
        })
    };
    let machine = |versions: &[&str], running: &str| {
        let packages: Vec<_> = versions.iter().flat_map(|one| of_version(one)).collect();
        let facts = facts(["rocky", "9.7"], &packages, &[]);
        let facts = with(facts, "running_kernel", json!(format!("{running}.x86_64")));
        let next = json!({"state": "known", "value": format!("{new}.x86_64")});
        with(facts, "next_kernel", next)
    };
    let names = "kernel kernel-core kernel-modules-core".to_owned();
    let waiting = "restart_needed installed".to_owned();
    site.report_kernels(&mut web, &machine(&[old, new], old))
        .await?;
    let expected = (waiting.clone(), of_kernel(), names);
    assert_eq!(site.row_of(LAST).await?, expected);
    let others = site.restart_and_others(web.machine()).await?;
    assert_eq!(others, (of_kernel(), json!([])));

    // Somebody removed it while it runs. The new one has its place, and its first package names it.
    site.report_kernels(&mut web, &machine(&[new], old)).await?;
    let expected = (waiting, of_kernel(), "kernel".to_owned());
    assert_eq!(site.row_of(LAST).await?, expected);
    let (_, answer) = site.one(LAST, "machines").await?;
    assert_eq!(answer["machines"][0]["old_versions"], json!([old]));

    site.report_kernels(&mut web, &machine(&[old, new], new))
        .await?;
    assert_eq!(site.short_assessment(web.machine()).await?, "assessed 0");
    let others = site.restart_and_others(web.machine()).await?;
    assert_eq!(others, (Value::Null, json!([format!("{old}.x86_64")])));
    site.stop().await
}
