//! A removed Machine: it is in no list and on no page, its Agent is revoked, and its rows and its History stay.

use serde_json::json;
use uuid::Uuid;

use super::ending::{End, JOINED, REMOVED, REVOKED};
use super::report::good;
use super::{Agent, RENEWAL, REPORT, Site, WORK};
use crate::running_infra::Answer;
use crate::signer::{Fields, Signer};
use crate::{TestResult, refusal, refused};

const REPORTS: &str = "SELECT count(*) FROM inventory.inventories WHERE machine_id = $1";
/// Whether the Machine and its identity have an end, and the time of the last one.
const ENDS: &str = "SELECT one.removed_at IS NOT NULL, two.revoked_at::text
    FROM machines.machines AS one JOIN machines.identities AS two ON two.machine_id = one.id
    WHERE one.id = $1";

impl Site {
    pub async fn listed_ids(&mut self) -> TestResult<Vec<Uuid>> {
        let list = self.browser.get("/api/v1/machines").await?;
        assert_eq!(list.status, 200, "{list:?}");
        let list = list.json()?;
        let machines = list["machines"].as_array().ok_or("no list")?;
        let ids = machines.iter().filter_map(|one| one["id"].as_str());
        Ok(ids.map(Uuid::parse_str).collect::<Result<_, _>>()?)
    }

    pub async fn inventory_of(&mut self, agent: &Agent) -> TestResult<Answer> {
        let path = format!("/api/v1/machines/{}/inventory", agent.machine_id);
        self.browser.get(&path).await
    }

    async fn ends_of(&self, agent: &Agent) -> TestResult<(bool, Option<String>)> {
        let ends = sqlx::query_as(ENDS).bind(agent.machine_id);
        Ok(ends.fetch_one(&self.infra.database.pool).await?)
    }

    pub async fn reports_of(&self, agent: &Agent) -> TestResult<i64> {
        let reports = sqlx::query_scalar(REPORTS).bind(agent.machine_id);
        Ok(reports.fetch_one(&self.infra.database.pool).await?)
    }
}

#[tokio::test]
async fn container_a_removed_machine_is_nowhere_and_its_history_stays() -> TestResult {
    let mut site = Site::start("removed").await?;
    let agent = site.join("web-01").await?;
    let same_name = site.join("web-01").await?;
    let own = Signer::of(&site.infra).await?;
    site.end(End::Remove, &agent).await?;

    assert_eq!(site.listed_ids().await?, [same_name.machine_id]);
    let page = site.inventory_of(&agent).await?;
    assert_eq!(refusal(&page), refused(404, "not_found"));
    let fields = Fields::of_an_expired_agent(agent.identity, 1)?;
    for shown in [agent.shown()?, agent.shown_with(&own, &fields)?] {
        for path in [WORK, RENEWAL, REPORT] {
            let refusal = site.refusal(&shown, path).await?;
            assert_eq!(refusal, refused(403, "identity_revoked"), "{path}");
        }
    }
    // One entry for both changes, and all that was there before.
    assert_eq!(site.entries_of(&agent).await?, [JOINED, REMOVED]);
    let (is_removed, revoked_at) = site.ends_of(&agent).await?;
    assert!(is_removed && revoked_at.is_some(), "{revoked_at:?}");
    assert_eq!(site.reports_of(&agent).await?, 1, "the last report");

    assert_eq!(site.inventory_of(&same_name).await?.status, 200);
    let report = good(&same_name).to_string();
    let shown = same_name.shown()?;
    let answer = site.ask(Some(&shown), ["POST", REPORT], &report).await?;
    assert_eq!((answer.status, answer.json()?), (200, json!({})));
    // Nothing blocks the name: the same Machine can join again, and is a new one.
    let again = site.join("web-01").await?;
    let expected = [same_name.machine_id, again.machine_id];
    assert_eq!(site.listed_ids().await?, expected);
    // The last one goes too, and the list is empty as on a new Server.
    for agent in [&same_name, &again] {
        site.end(End::Remove, agent).await?;
    }
    let empty = site.browser.get("/api/v1/machines").await?;
    assert_eq!(empty.json()?, json!({"machines": []}));
    site.stop().await
}

#[tokio::test]
async fn container_a_removal_keeps_the_date_of_the_revocation() -> TestResult {
    let mut site = Site::start("revoked_and_removed").await?;
    let agent = site.join("web-01").await?;
    site.end(End::Revoke, &agent).await?;
    let (is_removed, revoked_at) = site.ends_of(&agent).await?;
    assert!(!is_removed && revoked_at.is_some(), "{revoked_at:?}");
    assert_eq!(site.listed_ids().await?, [agent.machine_id]);
    site.end(End::Remove, &agent).await?;
    assert_eq!(site.ends_of(&agent).await?, (true, revoked_at));
    assert!(site.listed_ids().await?.is_empty(), "still in the list");
    assert_eq!(site.entries_of(&agent).await?, [JOINED, REVOKED, REMOVED]);
    site.stop().await
}
