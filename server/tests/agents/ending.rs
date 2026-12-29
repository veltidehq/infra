//! Revoke and Remove as operations: the second request, two at the same time, an unknown Machine, the rights, and a database
//! that saves only a part.

use uuid::Uuid;

use super::{Agent, IDENTITY, Site};
use crate::history::entries;
use crate::history::saved_together::{COMMIT_FAILS, ENTRY_FAILS, ENTRY_IS_LOST, LOSS, REFUSAL};
use crate::machines::{delay, remove_delay, wait_for_delayed_write};
use crate::running_infra::Answer;
use crate::{ROWS, TestResult, browser_with, refusal, refused, session_secret};

const MACHINES: &str = "/api/v1/machines";
pub const JOINED: &str = "machine_joined agent done";
pub const REVOKED: &str = "agent_revoked local_account done";
pub const REMOVED: &str = "machine_removed local_account done";
pub const OLD_SIGN_IN: &str =
    "UPDATE access.sessions SET signed_in_at = now() - interval '15 minutes 1 second'";
const ENTRIES_OF: &str = "SELECT concat_ws(' ', action, person, result) FROM history.entries
    WHERE machine_id = $1 ORDER BY occurred_at, id";

/// The two operations that end an Agent.
#[derive(Clone, Copy, Debug)]
pub enum End {
    Revoke,
    Remove,
}

impl End {
    fn address(self, machine: &str) -> String {
        match self {
            Self::Revoke => format!("{MACHINES}/{machine}/identity"),
            Self::Remove => format!("{MACHINES}/{machine}"),
        }
    }

    fn entry(self) -> &'static str {
        match self {
            Self::Revoke => REVOKED,
            Self::Remove => REMOVED,
        }
    }

    /// The write that ends something first.
    fn write(self) -> &'static str {
        match self {
            Self::Revoke => "UPDATE OF revoked_at ON machines.identities",
            Self::Remove => "UPDATE OF removed_at ON machines.machines",
        }
    }
}

impl Site {
    /// What the page sends after Confirm.
    pub async fn send_end(&mut self, end: End, machine: &str) -> TestResult<Answer> {
        let own = self.infra.url.clone();
        let address = end.address(machine);
        self.browser.send("DELETE", &address, &[&own]).await
    }

    pub async fn end(&mut self, end: End, agent: &Agent) -> TestResult {
        let answer = self.send_end(end, &agent.machine_id.to_string()).await?;
        let said = (answer.status, answer.body.as_str());
        assert_eq!(said, (204, ""), "{end:?}");
        Ok(())
    }

    /// The entries that name this Machine, the oldest first.
    pub async fn entries_of(&self, agent: &Agent) -> TestResult<Vec<String>> {
        let entries = sqlx::query_scalar(ENTRIES_OF).bind(agent.machine_id);
        Ok(entries.fetch_all(&self.infra.database.pool).await?)
    }
}

#[tokio::test]
async fn container_a_second_end_changes_nothing() -> TestResult {
    let mut site = Site::start("second_end").await?;
    let agent = site.join("web-01").await?;
    let other = site.join("web-02").await?;
    // Neither of the two is in the list of what needs a sign-in from the last 15 minutes.
    site.infra.database.change(OLD_SIGN_IN).await?;
    let mut expected = vec![JOINED];
    for end in [End::Revoke, End::Remove] {
        site.end(end, &agent).await?;
        expected.push(end.entry());
        assert_eq!(site.entries_of(&agent).await?, expected, "{end:?}");
        let rows = site.infra.database.text(ROWS).await?;
        site.end(end, &agent).await?;
        let is_same = site.infra.database.text(ROWS).await? == rows;
        assert!(is_same, "a row changed after the second {end:?}");
    }
    assert_eq!(site.entries_of(&other).await?, [JOINED]);
    site.stop().await
}

#[tokio::test]
async fn container_two_ends_at_the_same_time_are_one_change() -> TestResult {
    let mut site = Site::start("two_ends").await?;
    for end in [End::Revoke, End::Remove] {
        let agent = site.join("web-01").await?;
        let machine = agent.machine_id.to_string();
        let mut other = browser_with(&site.infra, &session_secret(&site.browser)?);
        let own = site.infra.url.clone();
        let own = [own.as_str()];
        delay(&site.infra, end.write(), 1.0).await?;
        let address = end.address(&machine);
        let first = site.browser.send("DELETE", &address, &own);
        let (first, second) = tokio::join!(first, async {
            wait_for_delayed_write(&site.infra).await?;
            other.send("DELETE", &address, &own).await
        });
        assert_eq!((first?.status, second?.status), (204, 204), "{end:?}");
        assert_eq!(site.entries_of(&agent).await?, [JOINED, end.entry()]);
        remove_delay(&site.infra).await?;
    }
    site.stop().await
}

/// Each of the two has a row that the other one needs, so a wrong lock lets PostgreSQL stop one of them.
#[tokio::test]
async fn container_a_removal_during_a_revocation_stops_neither() -> TestResult {
    let mut site = Site::start("revoke_and_remove").await?;
    let agent = site.join("web-01").await?;
    let machine = agent.machine_id.to_string();
    let mut other = browser_with(&site.infra, &session_secret(&site.browser)?);
    let own = site.infra.url.clone();
    let own = [own.as_str()];
    delay(&site.infra, End::Revoke.write(), 1.0).await?;
    let (revoke, remove) = (End::Revoke.address(&machine), End::Remove.address(&machine));
    let revocation = site.browser.send("DELETE", &revoke, &own);
    let (revocation, removal) = tokio::join!(revocation, async {
        wait_for_delayed_write(&site.infra).await?;
        other.send("DELETE", &remove, &own).await
    });
    assert_eq!((revocation?.status, removal?.status), (204, 204));
    assert_eq!(site.entries_of(&agent).await?, [JOINED, REVOKED, REMOVED]);
    site.stop().await
}

#[tokio::test]
async fn container_only_a_machine_of_the_list_can_end() -> TestResult {
    let mut site = Site::start("unknown_end").await?;
    let agent = site.join("web-01").await?;
    let removed = site.join("web-02").await?;
    site.end(End::Remove, &removed).await?;
    let rows = site.infra.database.text(ROWS).await?;
    let not_found = refused(404, "not_found");
    let nobody = Uuid::now_v7().to_string();
    // The ID of the identity is not the one of the Machine.
    let identity = agent.identity.to_string();
    for id in [&nobody, &identity, "no-id", "1", "%00", "%FF"] {
        for end in [End::Revoke, End::Remove] {
            let answer = site.send_end(end, id).await?;
            assert_eq!(refusal(&answer), not_found, "{end:?} {id}");
        }
    }
    let answer = site
        .send_end(End::Revoke, &removed.machine_id.to_string())
        .await?;
    assert_eq!(refusal(&answer), not_found, "Revoke after Remove");
    let is_same = site.infra.database.text(ROWS).await? == rows;
    assert!(is_same, "a row changed");
    site.stop().await
}

#[tokio::test]
async fn container_nobody_else_ends_a_machine() -> TestResult {
    let mut site = Site::start("no_right_to_end").await?;
    let agent = site.join("web-01").await?;
    let machine = agent.machine_id.to_string();
    let own = site.infra.url.clone();
    let mut expected = entries(&site.infra).await?;
    for (end, action) in [
        (End::Revoke, "agent_revoked"),
        (End::Remove, "machine_removed"),
    ] {
        let address = end.address(&machine);
        let mut stranger = site.infra.browser();
        let answer = stranger.send("DELETE", &address, &[&own]).await?;
        assert_eq!(refusal(&answer), refused(401, "signed_out"), "{end:?}");
        expected.push(format!("{action} not_signed_in refused signed_out"));
        // Another site can use the session of the person, and only the origin shows it.
        let evil = ["https://evil.example"];
        let answer = site.browser.send("DELETE", &address, &evil).await?;
        assert_eq!(refusal(&answer), refused(403, "wrong_origin"), "{end:?}");
        expected.push(format!("{action} not_signed_in refused wrong_origin"));
    }
    assert_eq!(entries(&site.infra).await?, expected);
    assert_eq!(site.entries_of(&agent).await?, [JOINED]);
    // The control: the same addresses work for the person.
    for end in [End::Revoke, End::Remove] {
        site.end(end, &agent).await?;
    }
    site.stop().await
}

#[tokio::test]
async fn container_an_end_and_its_entry_are_saved_together() -> TestResult {
    let mut site = Site::start("end_and_entry").await?;
    let agent = site.join("web-01").await?;
    for function in [REFUSAL, LOSS] {
        let pool = &site.infra.database.pool;
        sqlx::raw_sql(function).execute(pool).await?;
    }
    let rows = site.infra.database.text(ROWS).await?;
    for end in [End::Revoke, End::Remove] {
        for planted in [ENTRY_FAILS, ENTRY_IS_LOST, COMMIT_FAILS] {
            let name = planted.name;
            let pool = site.infra.database.pool.clone();
            sqlx::raw_sql(planted.plant).execute(&pool).await?;
            let answer = site.send_end(end, &agent.machine_id.to_string()).await?;
            let not_ready = refused(503, "not_ready");
            assert_eq!(refusal(&answer), not_ready, "{end:?}: {name}");
            let is_same = site.infra.database.text(ROWS).await? == rows;
            assert!(is_same, "{end:?}: {name}: a row changed");
            sqlx::raw_sql(planted.remove).execute(&pool).await?;
        }
    }
    // Without a planted failure both pass, so each failure above had that cause.
    for end in [End::Revoke, End::Remove] {
        site.end(end, &agent).await?;
    }
    assert_eq!(site.entries_of(&agent).await?, [JOINED, REVOKED, REMOVED]);
    let kept = sqlx::query_scalar(IDENTITY).bind(agent.machine_id);
    let kept: Vec<Uuid> = kept.fetch_all(&site.infra.database.pool).await?;
    assert_eq!(kept, [agent.identity], "the row of the identity");
    site.stop().await
}
