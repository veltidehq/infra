//! The longest time for an accepted risk: who changes it, what it refuses, and that it is for new acceptances only.

use serde_json::{Value, json};

use super::accepted::{ACCEPTED_NOW, ID, body, day};
use crate::TestResult;
use crate::pretend_data::{Data, ago, days};
use crate::vulnerability_data::Site;
use crate::vulnerability_data::reported::Reporter;

const SETTINGS: &str = "/api/v1/settings/accepted-risks";
const ENTRIES: &str = "SELECT coalesce(string_agg(concat_ws(' ', person, longest_months, machine_id), ', ' ORDER BY occurred_at), '')
    FROM history.entries WHERE action = 'acceptance_limit_changed' AND result = 'done'";
const ONE_YEAR: &str =
    "SELECT to_char((now() AT TIME ZONE 'UTC')::date + interval '12 months', 'YYYY-MM-DD')";
const THREE_MONTHS: &str =
    "SELECT to_char((now() AT TIME ZONE 'UTC')::date + interval '3 months', 'YYYY-MM-DD')";

impl Site {
    async fn limit(&mut self) -> TestResult<Value> {
        let answer = self.browser.get(SETTINGS).await?;
        assert_eq!(answer.status, 200, "{answer:?}");
        answer.json()
    }

    async fn set_limit(&mut self, body: &str) -> TestResult<u16> {
        let answer = self.browser.send_json("PUT", SETTINGS, body).await?;
        if answer.status == 400 {
            assert_eq!(answer.json()?["error"]["code"], "invalid_request");
        }
        Ok(answer.status)
    }
}

#[tokio::test]
async fn container_a_new_limit_is_for_new_acceptances() -> TestResult {
    let mut site = Site::start("longest_acceptance", &Data::new(ago(days(1))?)?).await?;
    assert_eq!(site.first_check().await?, "activated");
    let all = site.open_ones(&["web-01", "web-02"]).await?;
    let ids: Vec<_> = all.iter().map(Reporter::machine).collect();
    let year = site.infra.database.text(ONE_YEAR).await?;
    let first = json!({"longest_months": 12, "last_day": year});
    assert_eq!(site.limit().await?, first);
    let until_a_year = body(&ids[..1], &year);
    assert_eq!(site.ask_to_accept(ID, &until_a_year).await?.0, 200);

    for wrong in [
        r#"{"longest_months": 0}"#,
        r#"{"longest_months": 25}"#,
        r#"{"longest_months": 1.5}"#,
        r#"{"longest_months": "3"}"#,
        r#"{"longest_months": null}"#,
        r#"{"longest_months": 3, "until": "2027-01-31"}"#,
        "{}",
        "3 months",
    ] {
        assert_eq!(site.set_limit(wrong).await?, 400, "{wrong}");
    }
    assert_eq!(site.limit().await?, first);
    // The same number is no change.
    assert_eq!(site.set_limit(r#"{"longest_months": 12}"#).await?, 204);
    assert_eq!(site.infra.database.text(ENTRIES).await?, "");

    for _ in 0..2 {
        assert_eq!(site.set_limit(r#"{"longest_months": 3}"#).await?, 204);
    }
    assert_eq!(site.infra.database.text(ENTRIES).await?, "local_account 3");
    let last = site.infra.database.text(THREE_MONTHS).await?;
    let now = json!({"longest_months": 3, "last_day": last});
    assert_eq!(site.limit().await?, now);
    let page = site.browser.get("/api/v1/history-entries").await?.json()?;
    let newest = &page["history_entries"][0];
    assert_eq!(
        (&newest["action"], &newest["longest_months"]),
        (&json!("acceptance_limit_changed"), &json!(3))
    );

    // The form was open with a later day.
    let refused = site.ask_to_accept(ID, &body(&ids[1..], &day(95)?)).await?;
    assert_eq!(refused, (400, json!("end_not_permitted")));
    assert_eq!(site.infra.database.number(ACCEPTED_NOW).await?, 1);
    let risk = &site.row_on(ID, ids[0]).await?["accepted_risk"];
    assert_eq!(risk["until"], json!(year), "the one that was there stays");
    assert_eq!(
        site.ask_to_accept(ID, &body(&ids[1..], &last)).await?.0,
        200
    );
    site.stop().await
}
