//! A Machine that somebody installed again: which join causes the question, about which Machine it is, and that it stops nobody.

use serde_json::{Value, json};
use uuid::Uuid;

use super::ending::{End, JOINED};
use super::replacement_answers::Decision;
use super::session::done;
use super::{AT_ONCE, Agent, RENEWAL, REPORT, SESSION, Site, assert_held, said};
use crate::TestResult;
use crate::history::entries;
use crate::running_infra::Answer;

/// What manufacturers write in place of an ID. The last two are one value with the two orders of its bytes.
const PLACEHOLDERS: [&str; 5] = [
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
    "03000200-0400-0500-0006-000700080009",
    "00020003-0004-0005-0006-000700080009",
];

/// The hardware ID of a Machine that no other one has.
pub fn hardware() -> String {
    Uuid::now_v7().to_string()
}

impl Site {
    /// The Machine about which Infra asks on the page of this one.
    pub async fn question(&mut self, new: &Agent) -> TestResult<Option<Uuid>> {
        let listed = self.listed_of(new).await?;
        let about = listed.get("possible_replacement_of");
        match about.ok_or("the list has no field possible_replacement_of")? {
            Value::Null => Ok(None),
            about => Ok(Some(about.as_str().ok_or("no text")?.parse()?)),
        }
    }

    /// An old Machine that reported, and the new one on the same hardware, which reported too.
    pub async fn reinstalled(&mut self, name: &str) -> TestResult<(Agent, Agent)> {
        let hardware = hardware();
        let old = self.join_on(name, Some(&hardware)).await?;
        let new = self.join_on(name, Some(&hardware)).await?;
        assert_eq!(self.question(&new).await?, Some(old.machine_id));
        Ok((old, new))
    }

    /// Infra takes each request of this Agent, and holds the one for work.
    pub async fn assert_works(&self, agent: &Agent, when: &str) -> TestResult {
        for path in [SESSION, RENEWAL, REPORT] {
            let outcome = self.outcome(agent, &agent.session, path).await?;
            assert_eq!(outcome, done(), "{path} {when}");
        }
        let mut held = self.begin_work(&agent.shown()?).await?;
        assert_held([&mut held], AT_ONCE / 5).await
    }
}

#[tokio::test]
async fn container_a_join_on_known_hardware_asks_about_the_old_machine() -> TestResult {
    let mut site = Site::start("known_hardware").await?;
    let hardware = hardware();
    let old = site.join_on("web-09", Some(&hardware)).await?;
    let other = site.join_on("web-02", Some(&self::hardware())).await?;
    assert_eq!(site.question(&old).await?, None);
    let without_age = |mut listed: Value| {
        listed["seconds_since_report"] = json!(0);
        listed
    };
    let old_before = without_age(site.listed_of(&old).await?);
    let mut written = entries(&site.infra).await?;

    // The firmware can give the same ID in capital letters, and the new system can have another host name.
    let capitals = hardware.to_ascii_uppercase();
    assert_ne!(capitals, hardware);
    let new = site.join_only_on("web-10", Some(&capitals)).await?;
    assert_ne!(new.machine_id, old.machine_id);
    let ids = [old.machine_id, other.machine_id, new.machine_id];
    assert_eq!(site.listed_ids().await?, ids);
    assert_eq!(site.question(&new).await?, Some(old.machine_id));
    let listed = site.listed_of(&new).await?;
    assert_eq!(listed["name"], "web-10");
    // The question is about the new Machine only, and a join is one change.
    let old_after = without_age(site.listed_of(&old).await?);
    assert_eq!(old_after, old_before);
    assert_eq!(site.question(&other).await?, None);
    written.push(JOINED.to_owned());
    assert_eq!(entries(&site.infra).await?, written);

    // Infra asks the new Agent for its first report, and takes it while nobody answered.
    let work = Answer::read(&said(site.begin_work(&new.shown()?).await?).await?)?;
    assert_eq!(work.json()?["operation"], "report");
    for agent in [&new, &old, &other] {
        site.assert_works(agent, "with an open question").await?;
    }
    assert_eq!(site.reports_of(&new).await?, 1);
    site.infra.stop_program()?;
    site.infra.start_again().await?;
    assert_eq!(site.question(&new).await?, Some(old.machine_id));

    // Nobody who can only view the Machines gets the ID of the hardware.
    let list = site.browser.get("/api/v1/machines").await?;
    let page = site.inventory_of(&new).await?;
    for answer in [&list, &page] {
        assert_eq!(answer.status, 200, "{answer:?}");
        let text = answer.body.to_ascii_lowercase();
        assert!(!text.contains(&hardware), "an answer has the hardware ID");
    }
    site.stop().await
}

#[tokio::test]
async fn container_only_the_same_hardware_causes_a_question() -> TestResult {
    let mut site = Site::start("same_name").await?;
    site.join_on("web-09", Some(&hardware())).await?;
    // The same name with other hardware, with none, and as an older Agent sends it.
    for hardware in [Some(hardware()), None, None] {
        let new = site.join_on("web-09", hardware.as_deref()).await?;
        assert_eq!(site.question(&new).await?, None, "{hardware:?}");
    }
    // Many different computers have such an ID.
    for placeholder in PLACEHOLDERS {
        for number in [1, 2] {
            let new = site.join_only_on("web-09", Some(placeholder)).await?;
            let question = site.question(&new).await?;
            assert_eq!(question, None, "{placeholder}, join {number}");
        }
    }
    // The control: one digit more in a placeholder is an ID.
    let real = "03000200-0400-0500-0006-000700080010";
    let old = site.join_only_on("web-09", Some(real)).await?;
    let new = site.join_only_on("web-09", Some(real)).await?;
    assert_eq!(site.question(&new).await?, Some(old.machine_id));
    site.stop().await
}

#[tokio::test]
async fn container_a_question_is_about_one_machine_that_nobody_removed() -> TestResult {
    let mut site = Site::start("one_question").await?;
    let hardware = hardware();
    let same = Some(hardware.as_str());
    let first = site.join_only_on("web-09", same).await?;
    let second = site.join_only_on("db-01", same).await?;
    assert_eq!(site.question(&second).await?, Some(first.machine_id));
    // The one with the same name comes before a later one.
    let third = site.join_only_on("web-09", same).await?;
    assert_eq!(site.question(&third).await?, Some(first.machine_id));
    // Of two with the same name, the one that joined last, also when an older one reported later.
    assert_eq!(site.send_new_facts(&first).await?.status, 200);
    let fourth = site.join_only_on("web-09", same).await?;
    assert_eq!(site.question(&fourth).await?, Some(third.machine_id));
    // Without the same name, the one that joined last.
    let fifth = site.join_only_on("app-01", same).await?;
    assert_eq!(site.question(&fifth).await?, Some(fourth.machine_id));

    // Somebody removes the one with the question about it. Infra does not look for another one.
    site.end(End::Remove, &fourth).await?;
    assert_eq!(site.question(&fifth).await?, None);
    let sixth = site.join_only_on("web-09", same).await?;
    assert_eq!(site.question(&sixth).await?, Some(third.machine_id));
    // A revoked Machine is still in the list, and its record can go on.
    site.end(End::Revoke, &third).await?;
    assert_eq!(site.question(&sixth).await?, Some(third.machine_id));
    let seventh = site.join_only_on("db-01", same).await?;
    assert_eq!(site.question(&seventh).await?, Some(second.machine_id));
    site.stop().await
}

/// Two Agents use the new identity, or it ended: then nobody can say which Machine would get the record.
#[tokio::test]
async fn container_a_question_goes_away_with_the_new_identity() -> TestResult {
    let mut site = Site::start("closed_question").await?;
    let (old, new) = site.reinstalled("web-01").await?;
    site.end(End::Revoke, &new).await?;
    assert_eq!(site.question(&new).await?, None, "revoked");
    assert_eq!(site.question(&old).await?, None);
    let (_, new) = site.reinstalled("web-02").await?;
    site.make_conflict(&new).await?;
    assert_eq!(site.question(&new).await?, None, "in a conflict");
    // A conflict of the old Machine is a reason for the question, and not against it.
    let (old, new) = site.reinstalled("web-03").await?;
    site.make_conflict(&old).await?;
    assert_eq!(site.question(&new).await?, Some(old.machine_id));
    site.stop().await
}

/// Only a new Machine that continues the record in conflict ends the conflict.
#[tokio::test]
async fn container_a_record_in_conflict_comes_first_also_after_its_copy_joined() -> TestResult {
    let mut site = Site::start("copy_first").await?;
    let hardware = hardware();
    let same = Some(hardware.as_str());
    let original = site.join_on("web-09", same).await?;
    site.make_conflict(&original).await?;
    let copy = site.join_only_on("web-10", same).await?;
    assert_eq!(site.question(&copy).await?, Some(original.machine_id));
    site.answer(&copy, Decision::No).await?;
    // The copy joined last, and it has the name of this one too.
    let correct = site.join_on("web-10", same).await?;
    assert_eq!(site.question(&correct).await?, Some(original.machine_id));
    site.continue_record(&correct, &original).await?;
    let listed = site.listed_of(&original).await?;
    assert_eq!(listed["conflict_since"], Value::Null);
    // Without the conflict, the name decides again.
    let next = site.join_only_on("web-10", same).await?;
    assert_eq!(site.question(&next).await?, Some(copy.machine_id));

    // A person who revoked the Agent ended its conflict too.
    site.make_conflict(&correct).await?;
    site.end(End::Revoke, &original).await?;
    let last = site.join_only_on("app-01", same).await?;
    assert_eq!(site.question(&last).await?, Some(next.machine_id));
    site.stop().await
}
