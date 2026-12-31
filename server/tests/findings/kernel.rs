//! Several installed kernels with the real Grype: the one that runs, the one of the next start, the older ones, and the same answer on
//! all pages.

use serde_json::{Value, json};
use uuid::Uuid;

use super::deb;
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::matching::{JOBS_LIMIT, update};
use crate::vulnerability_data::reported::{Reporter, facts, package, with};

const UBUNTU: [&str; 2] = ["ubuntu", "24.04"];
/// Each kernel with its number and its upload. The first two have all 28 vulnerabilities of the data, the third only the last one of
/// them, and the fourth has none.
const OLDEST: [&str; 2] = ["22", "22"];
const OLD: [&str; 2] = ["31", "31"];
const NEW: [&str; 2] = ["41", "41"];
const FIXED: [&str; 2] = ["55", "57"];
const CLOSED: &str = "CVE-2024-26922";
pub const LAST: &str = "CVE-2024-53104";

fn name([number, _]: [&str; 2]) -> String {
    format!("6.8.0-{number}-generic")
}

fn version([number, upload]: [&str; 2]) -> String {
    format!("6.8.0-{number}.{upload}")
}

/// The packages of these kernels: an image, its modules, and a tool that has no flavour in its name.
fn packages(kernels: &[[&str; 2]]) -> Vec<Value> {
    let of_one = |kernel: &[&str; 2]| {
        let (name, version) = (name(*kernel), version(*kernel));
        [
            deb(&format!("linux-image-{name}"), &version, "linux-signed"),
            deb(&format!("linux-modules-{name}"), &version, "linux"),
            deb(
                &format!("linux-tools-6.8.0-{}", kernel[0]),
                &version,
                "linux",
            ),
        ]
    };
    kernels.iter().flat_map(of_one).collect()
}

/// A Machine with these installed kernels. The next one is `None` when somebody has an own boot menu.
fn machine(kernels: &[[&str; 2]], running: [&str; 2], next: Option<[&str; 2]>) -> Value {
    let facts = with(
        facts(UBUNTU, &packages(kernels), &[]),
        "running_kernel",
        json!(name(running)),
    );
    let next = match next {
        Some(next) => json!({"state": "known", "value": name(next)}),
        None => json!({"state": "unknown", "value": "own_choice"}),
    };
    with(facts, "next_kernel", next)
}

pub fn of_kernel() -> Value {
    json!({"needs": "reboot", "services": [], "others": [], "is_old_kernel": true})
}

impl Site {
    /// The state, the fix, the restart and the names of the packages, as the table of the CVE has them for the only Machine.
    pub async fn row_of(&mut self, id: &str) -> TestResult<(String, Value, String)> {
        let (status, answer) = self.one(id, "machines").await?;
        assert_eq!(status, 200, "{id}: {answer}");
        let row = &answer["machines"][0];
        let words = format!("{} {}", row["state"], row["fix"]).replace('"', "");
        let installed = row["installed"].as_array().into_iter().flatten();
        let names: Vec<_> = installed.filter_map(|one| one["name"].as_str()).collect();
        Ok((words, row["restart"].clone(), names.join(" ")))
    }

    pub async fn report_kernels(&self, web: &mut Reporter, facts: &Value) -> TestResult {
        self.report(web, facts).await?;
        self.wait_for_jobs(JOBS_LIMIT).await
    }

    /// The restart that the list of the Machines has, and the other kernels on the page of the Machine.
    pub async fn restart_and_others(&mut self, machine: Uuid) -> TestResult<(Value, Value)> {
        let restart = self.assessment(machine).await?["restart"].clone();
        let inventory = self.read(machine, "inventory").await?;
        Ok((restart, inventory["report"]["other_kernels"].clone()))
    }
}

fn names_of(kernel: [&str; 2]) -> String {
    let name = name(kernel);
    let tool = kernel[0];
    format!("linux-image-{name} linux-modules-{name} linux-tools-6.8.0-{tool}")
}

#[tokio::test]
async fn container_an_old_kernel_needs_a_reboot() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_kernel", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let id = web.machine();
    let before = machine(&[OLDEST, OLD], OLD, Some(OLD));
    site.report_kernels(&mut web, &before).await?;
    assert_eq!(site.short_assessment(id).await?, "assessed 28");
    let open = ("open not_in_sources".to_owned(), Value::Null, names_of(OLD));
    assert_eq!(site.row_of(CLOSED).await?, open);
    let others = json!([name(OLDEST)]);
    assert_eq!(
        site.restart_and_others(id).await?,
        (Value::Null, others.clone())
    );

    // The new kernel is installed, and the old one runs.
    let all = [OLDEST, OLD, NEW];
    site.report_kernels(&mut web, &machine(&all, OLD, Some(NEW)))
        .await?;
    let waiting = "restart_needed installed".to_owned();
    let expected = (waiting.clone(), of_kernel(), names_of(OLD));
    assert_eq!(site.row_of(CLOSED).await?, expected);
    let (words, restart, _) = site.row_of(LAST).await?;
    assert_eq!((&*words, restart), ("open not_in_sources", Value::Null));
    assert_eq!(site.restart_and_others(id).await?, (of_kernel(), others));
    let first = "linux: nothing to open, outside_infra, 28";
    let changes = format!("{first}; linux: open to restart_needed, outside_infra, 27");
    assert_eq!(site.changes(id).await?, changes);
    let inventory = site.read(id, "inventory").await?;
    let kernels = ["running_kernel", "next_kernel"].map(|one| inventory["report"][one].clone());
    assert_eq!(kernels, [json!(name(OLD)), json!(name(NEW))]);
    let assessment = site.assessment(id).await?;
    let system = (&assessment["system"], &assessment["release"]);
    assert_eq!(system, (&json!("ubuntu"), &json!("24.04")));

    // After the reboot, the two older ones only lie on the disk.
    site.report_kernels(&mut web, &machine(&all, NEW, Some(NEW)))
        .await?;
    assert_eq!(site.short_assessment(id).await?, "assessed 1");
    // The old one is still on the disk, and it does not count.
    let fixed = ("fixed null".to_owned(), Value::Null, names_of(OLD));
    assert_eq!(site.row_of(CLOSED).await?, fixed);
    let (words, _, names) = site.row_of(LAST).await?;
    assert_eq!(
        (words, names),
        ("open not_in_sources".into(), names_of(NEW))
    );
    let others = json!([name(OLDEST), name(OLD)]);
    assert_eq!(site.restart_and_others(id).await?, (Value::Null, others));
    let ended = "linux: restart_needed to fixed, outside_infra, 27";
    assert_eq!(site.changes(id).await?, format!("{changes}; {ended}"));

    // Without a vulnerability, the Machine still needs its reboot.
    site.report_kernels(
        &mut web,
        &machine(&[FIXED, ["56", "58"]], FIXED, Some(["56", "58"])),
    )
    .await?;
    assert_eq!(site.short_assessment(id).await?, "assessed 0");
    assert_eq!(site.assessment(id).await?["restart"], of_kernel());
    site.stop().await
}

#[tokio::test]
async fn container_an_unknown_next_kernel_can_have_the_fix() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_own_boot_menu", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    site.report_kernels(&mut web, &machine(&[OLD, NEW], OLD, None))
        .await?;
    let expected = (
        "restart_needed installed".to_owned(),
        of_kernel(),
        names_of(OLD),
    );
    assert_eq!(site.row_of(CLOSED).await?, expected);
    let expected = ("open not_in_sources".to_owned(), Value::Null, names_of(OLD));
    assert_eq!(site.row_of(LAST).await?, expected);
    let restart = site.restart_and_others(web.machine()).await?;
    assert_eq!(restart, (of_kernel(), json!([name(NEW)])));
    site.stop().await
}

#[tokio::test]
async fn container_a_kernel_that_is_not_installed_any_more_still_counts() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_removed_kernel", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let removed = machine(&[FIXED], OLD, Some(FIXED));
    let known = with(
        removed.clone(),
        "running_kernel_version",
        json!(version(OLD)),
    );
    site.report_kernels(&mut web, &known).await?;
    assert_eq!(site.short_assessment(web.machine()).await?, "assessed 28");
    let image = format!("linux-image-{}", name(FIXED));
    let waiting = ("restart_needed installed".to_owned(), of_kernel(), image);
    assert_eq!(site.row_of(CLOSED).await?, waiting);
    // Without the version, the earlier Findings stay.
    site.report_kernels(&mut web, &removed).await?;
    assert_eq!(site.short_assessment(web.machine()).await?, "assessed 28");
    assert_eq!(site.row_of(CLOSED).await?, waiting);
    let rebooted = machine(&[FIXED], FIXED, Some(FIXED));
    site.report_kernels(&mut web, &rebooted).await?;
    assert_eq!(site.short_assessment(web.machine()).await?, "assessed 0");

    // Debian installs another build with the same name.
    let kernel = "6.12.57+deb13-amd64";
    let image = package(
        &format!("linux-image-{kernel}"),
        "6.12.57-1",
        ["linux-signed-amd64", "6.12.57+1"],
        "Debian",
    );
    let same = with(
        facts(["debian", "13"], &[image], &[]),
        "running_kernel",
        json!(kernel),
    );
    let same = with(
        same,
        "next_kernel",
        json!({"state": "known", "value": kernel}),
    );
    let mut db = site.join("db-01").await?;
    for (version, count, restart) in [
        ("6.11.2-1", "assessed 1", of_kernel()),
        ("6.12.57-1", "assessed 0", Value::Null),
    ] {
        let facts = with(same.clone(), "running_kernel_version", json!(version));
        site.report_kernels(&mut db, &facts).await?;
        assert_eq!(site.short_assessment(db.machine()).await?, count);
        let assessment = site.assessment(db.machine()).await?;
        assert_eq!(assessment["restart"], restart, "{version}");
    }
    site.stop().await
}

/// The metapackage of Ubuntu 22.04 has five numbers. NOTE: the data of the tests has these kernels only for 24.04.
#[tokio::test]
async fn container_a_metapackage_with_five_numbers_offers_its_kernel() -> TestResult {
    let data = Data::new(ago(days(1))?)?;
    let mut site = Site::start("findings_metapackage", &data).await?;
    assert_eq!(site.first_check().await?, "activated");
    let mut web = site.join("web-01").await?;
    let meta = "linux-image-generic";
    let mut packages = packages(&[OLD]);
    packages.push(deb(meta, "6.8.0.31.31", "linux-meta"));
    let offer = update(meta, "6.8.0.41.52", "linux-meta", "Ubuntu");
    let mut facts = machine(&[], OLD, Some(OLD));
    facts["packages"]["value"] = json!(packages);
    facts["updates"]["value"] = json!([offer]);
    site.report_kernels(&mut web, &facts).await?;
    let open = |fix: &str| (format!("open {fix}"), Value::Null, names_of(OLD));
    assert_eq!(site.row_of(CLOSED).await?, open("available"));
    assert_eq!(site.row_of(LAST).await?, open("not_in_sources"));
    let (_, answer) = site.one(CLOSED, "machines").await?;
    assert_eq!(
        answer["machines"][0]["offered_versions"],
        json!(["6.8.0.41.52"])
    );
    site.stop().await
}
