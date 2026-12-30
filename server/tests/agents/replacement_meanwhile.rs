//! An answer about a reinstalled Machine while something else happens to one of the two: a report, a request for work, Revoke,
//! Remove, a conflict, or the answer of another person.

use std::time::Instant;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use super::ending::{End, JOINED, REMOVED, REVOKED};
use super::replacement::hardware;
use super::replacement_answers::{CONTINUED, DECLINED, Decision, NEW_VERSION, decide, new_facts};
use super::report::good;
use super::revocation::revoked;
use super::session::{conflict, done, outcome};
use super::sessions::CONFLICT;
use super::{AT_ONCE, Agent, HOLD, RENEWAL, REPORT, Site, assert_held, assert_no_work, said};
use crate::machines::{delay, delay_when, remove_delay, wait_for_delayed_write};
use crate::running_infra::{Answer, Browser};
use crate::{TestResult, browser_with, refusal, refused, session_secret};

const NEW_KERNEL: &str = "6.14.0-37-generic";
const MOVE: &str = "UPDATE OF machine_id ON machines.identities";
const REVOKE: &str = "UPDATE OF revoked_at ON machines.identities";
const REMOVE: &str = "UPDATE OF removed_at ON machines.machines";
const DECLINE: &str = "UPDATE OF possible_replacement_of ON machines.machines";
const FIND: &str = "UPDATE OF conflict_at ON machines.identities";
/// The report did not save anything yet, and has no row that somebody waits for.
const BEFORE_THE_REPORT: &str = "INSERT ON inventory.inventories";
/// The report has its own row, and not yet the one of the Machine.
const WITH_ITS_ROW: &str = "UPDATE ON inventory.inventories";
/// The report has its own row, and the one of the Machine.
const IN_THE_REPORT: &str = "UPDATE OF last_reported_at ON machines.machines";
const OPEN_IDENTITIES: &str = "SELECT count(*) FROM machines.identities
    WHERE machine_id = $1 AND revoked_at IS NULL";

fn other_machine() -> (u16, String) {
    refused(403, "other_machine")
}

impl Site {
    async fn open_identities(&self, machine: Uuid) -> TestResult<i64> {
        let open = sqlx::query_scalar(OPEN_IDENTITIES).bind(machine);
        Ok(open.fetch_one(&self.infra.database.pool).await?)
    }

    /// An old Machine, and a new one on the same hardware. The new one possibly reported before.
    async fn reinstalled_with(&mut self, has_report: bool) -> TestResult<(Agent, Agent)> {
        let hardware = hardware();
        let old = self.join_on("web-09", Some(&hardware)).await?;
        let new = if has_report {
            self.join_on("web-09", Some(&hardware)).await?
        } else {
            self.join_only_on("web-09", Some(&hardware)).await?
        };
        Ok((old, new))
    }
}

#[tokio::test]
async fn container_a_report_of_the_new_agent_during_yes_is_moved_or_refused() -> TestResult {
    let mut site = Site::start("new_report_and_yes").await?;
    for (write, before, expected) in [
        (BEFORE_THE_REPORT, &[false, true][..], other_machine()),
        // Yes takes the same rows in the same order, or the two stop each other.
        (WITH_ITS_ROW, &[true], done()),
        (IN_THE_REPORT, &[false, true], done()),
    ] {
        for &has_report in before {
            let when = format!("{write}, a report before: {has_report}");
            let (old, new) = site.reinstalled_with(has_report).await?;
            // Only the write of this report waits. Yes possibly writes to the same tables.
            let condition = match write {
                IN_THE_REPORT => format!("new.id = '{}'", new.machine_id),
                WITH_ITS_ROW => format!(
                    "new.facts ->> 'running_kernel' = '{NEW_KERNEL}' AND new.facts <> old.facts"
                ),
                _ => format!("new.facts ->> 'running_kernel' = '{NEW_KERNEL}'"),
            };
            delay_when(&site.infra, write, &condition, 1.0).await?;
            let report = new_facts(&new)?;
            let shown = new.shown()?;
            let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
            wait_for_delayed_write(&site.infra).await?;
            site.continue_record(&new, &old).await?;
            let answer = Answer::read(&said(stream).await?)?;
            assert_eq!(outcome(&answer), expected, "{when}");
            remove_delay(&site.infra).await?;
            // The removed Machine has no facts that nobody can see.
            assert_eq!(site.reports_of(&new).await?, 0, "{when}");
            let seen = site.last_report(&old).await?;
            let is_moved = seen["running_kernel"] == NEW_KERNEL;
            assert_eq!(is_moved, expected == done(), "{when}: {seen}");
            // The Agent goes on in both cases, and in the same session.
            assert_eq!(site.send_new_facts(&new).await?.status, 200, "{when}");
            let seen = site.last_report(&old).await?;
            assert_eq!(seen["running_kernel"], NEW_KERNEL, "{when}");
            site.end(End::Remove, &old).await?;
        }
    }
    site.stop().await
}

#[tokio::test]
async fn container_no_report_of_the_old_agent_comes_after_yes() -> TestResult {
    let mut site = Site::start("old_report_and_yes").await?;
    for (write, expected) in [
        (BEFORE_THE_REPORT, revoked()),
        // This report was first, and the one of the new Agent takes its place.
        (IN_THE_REPORT, done()),
    ] {
        // Yes does not see the row of a first report that is almost saved.
        for [old_reported, new_reported] in [[true, true], [false, true], [false, false]] {
            let when = format!("{write}, reports before: {old_reported} and {new_reported}");
            let hardware = hardware();
            let old = if old_reported {
                site.join_on("web-09", Some(&hardware)).await?
            } else {
                site.join_only_on("web-09", Some(&hardware)).await?
            };
            let new = site.join_only_on("web-09", Some(&hardware)).await?;
            if new_reported {
                assert_eq!(site.send_new_facts(&new).await?.status, 200, "{when}");
            }
            // Not the writes of Yes, or a report that must come after it is complete before it.
            let condition = match write {
                IN_THE_REPORT => format!("new.id = '{}'", old.machine_id),
                _ => format!("new.facts ->> 'running_kernel' <> '{NEW_KERNEL}'"),
            };
            delay_when(&site.infra, write, &condition, 0.6).await?;
            let shown = old.shown()?;
            let report = good(&old).to_string();
            let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
            wait_for_delayed_write(&site.infra).await?;
            site.continue_record(&new, &old).await?;
            let answer = Answer::read(&said(stream).await?)?;
            assert_eq!(outcome(&answer), expected, "{when}");
            remove_delay(&site.infra).await?;
            // Without a report of the new Agent, the record has none.
            assert_eq!(
                site.reports_of(&old).await?,
                i64::from(new_reported),
                "{when}"
            );
            if new_reported {
                let seen = site.last_report(&old).await?;
                let seen = (&seen["running_kernel"], &seen["agent_version"]);
                assert_eq!(seen, (&json!(NEW_KERNEL), &json!(NEW_VERSION)), "{when}");
            }
            site.end(End::Remove, &old).await?;
        }
    }
    site.stop().await
}

/// Each request came before Yes, and the last part of its body comes after it.
#[tokio::test]
async fn container_a_slow_request_ends_as_the_answer_wants_it() -> TestResult {
    let mut site = Site::start("slow_and_yes").await?;
    for path in [RENEWAL, REPORT] {
        let (old, new) = site.reinstalled_with(true).await?;
        let body = |agent: &Agent| {
            if path == REPORT {
                new_facts(agent)
            } else {
                Ok(agent.session.body())
            }
        };
        let (of_old, of_new) = (body(&old)?, body(&new)?);
        let (mut first, rest) = site.begin_slowly(&old.shown()?, path, &of_old).await?;
        let (mut second, more) = site.begin_slowly(&new.shown()?, path, &of_new).await?;
        site.continue_record(&new, &old).await?;
        for (stream, rest) in [(&mut first, rest), (&mut second, more)] {
            stream.write_all(rest.as_bytes()).await?;
            stream.flush().await?;
        }
        let answer = Answer::read(&said(first).await?)?;
        assert_eq!(outcome(&answer), revoked(), "{path} of the old Agent");
        // Infra can take the report for the record, or refuse it. Then the Agent sends the next one.
        let answer = outcome(&Answer::read(&said(second).await?)?);
        let is_good = answer == done() || (path == REPORT && answer == other_machine());
        assert!(is_good, "{path} of the new Agent: {answer:?}");
        assert_eq!(site.reports_of(&new).await?, 0, "{path}");
        site.assert_works(&new, "after Yes").await?;
        assert_eq!(site.reports_of(&old).await?, 1, "{path}");
    }
    site.stop().await
}

#[tokio::test]
async fn container_a_request_that_waits_for_work_sees_the_answer_yes() -> TestResult {
    let mut site = Site::start("waiting_and_yes").await?;
    let (old, new) = site.reinstalled("web-09").await?;
    let sent = Instant::now();
    let mut of_old = site.begin_work(&old.shown()?).await?;
    let mut of_new = site.begin_work(&new.shown()?).await?;
    assert_held([&mut of_old, &mut of_new], AT_ONCE / 5).await?;
    site.continue_record(&new, &old).await?;
    let answer = Answer::read(&said(of_old).await?)?;
    assert_eq!(refusal(&answer), revoked());
    let time = sent.elapsed();
    let is_after_the_wait = (HOLD..HOLD + AT_ONCE).contains(&time);
    assert!(is_after_the_wait, "the refusal came after {time:?}");
    assert_no_work(&Answer::read(&said(of_new).await?)?, false)?;
    site.stop().await
}

/// What one person sends about the old or the new Machine.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sent {
    Yes,
    No,
    RevokeOld,
    RevokeNew,
    RemoveOld,
    RemoveNew,
}

impl Sent {
    /// The write in which it waits, with all that it locked before.
    fn write(self) -> &'static str {
        match self {
            Self::Yes => MOVE,
            Self::No => DECLINE,
            Self::RevokeOld | Self::RevokeNew => REVOKE,
            Self::RemoveOld | Self::RemoveNew => REMOVE,
        }
    }
}

/// Two requests of two persons, where the first one has its rows when the second one comes.
struct Meeting {
    sent: [Sent; 2],
    /// What the second one gets. The first one always gets 204.
    second: (u16, &'static str),
    /// The entries after the join.
    of_old: &'static [&'static str],
    of_new: &'static [&'static str],
    /// How many identities of the old Machine have no end.
    open: i64,
}

const fn meeting(
    sent: [Sent; 2],
    second: (u16, &'static str),
    of_old: &'static [&'static str],
    of_new: &'static [&'static str],
    open: i64,
) -> Meeting {
    Meeting {
        sent,
        second,
        of_old,
        of_new,
        open,
    }
}

const DONE: (u16, &str) = (204, "");
const NOT_FOUND: (u16, &str) = (404, "not_found");
const NOT_OPEN: (u16, &str) = (409, "replacement_not_open");

const MEETINGS: [Meeting; 12] = [
    meeting([Sent::Yes, Sent::Yes], DONE, &[CONTINUED], &[], 1),
    meeting([Sent::No, Sent::No], DONE, &[], &[DECLINED], 1),
    meeting([Sent::Yes, Sent::No], NOT_FOUND, &[CONTINUED], &[], 1),
    meeting([Sent::No, Sent::Yes], NOT_OPEN, &[], &[DECLINED], 1),
    // Else the person who revoked the Machine believes that its Agent has no access.
    meeting(
        [Sent::Yes, Sent::RevokeOld],
        DONE,
        &[CONTINUED, REVOKED],
        &[],
        0,
    ),
    meeting(
        [Sent::RevokeOld, Sent::Yes],
        DONE,
        &[REVOKED, CONTINUED],
        &[],
        1,
    ),
    meeting(
        [Sent::Yes, Sent::RemoveOld],
        DONE,
        &[CONTINUED, REMOVED],
        &[],
        0,
    ),
    meeting([Sent::RemoveOld, Sent::Yes], NOT_OPEN, &[REMOVED], &[], 0),
    meeting(
        [Sent::Yes, Sent::RevokeNew],
        NOT_FOUND,
        &[CONTINUED],
        &[],
        1,
    ),
    meeting([Sent::RevokeNew, Sent::Yes], NOT_OPEN, &[], &[REVOKED], 1),
    meeting([Sent::Yes, Sent::RemoveNew], DONE, &[CONTINUED], &[], 1),
    meeting([Sent::RemoveNew, Sent::Yes], NOT_FOUND, &[], &[REMOVED], 1),
];

#[tokio::test]
async fn container_two_persons_at_the_same_moment_make_one_change_after_the_other() -> TestResult {
    let mut site = Site::start("yes_and_others").await?;
    let own = site.infra.url.clone();
    let mut other = browser_with(&site.infra, &session_secret(&site.browser)?);
    for Meeting {
        sent,
        second,
        of_old,
        of_new,
        open,
    } in MEETINGS
    {
        let (old, new) = site.reinstalled_with(true).await?;
        let [old_id, new_id] = [&old, &new].map(|agent| agent.machine_id.to_string());
        let ask = async |browser: &mut Browser, sent: Sent| {
            let address = match sent {
                Sent::Yes => {
                    return decide(browser, &own, &new_id, Decision::Yes(old.machine_id)).await;
                }
                Sent::No => return decide(browser, &own, &new_id, Decision::No).await,
                Sent::RevokeOld => format!("/api/v1/machines/{old_id}/identity"),
                Sent::RevokeNew => format!("/api/v1/machines/{new_id}/identity"),
                Sent::RemoveOld => format!("/api/v1/machines/{old_id}"),
                Sent::RemoveNew => format!("/api/v1/machines/{new_id}"),
            };
            browser.send("DELETE", &address, &[&own]).await
        };
        delay(&site.infra, sent[0].write(), 0.6).await?;
        let (first, later) = tokio::join!(ask(&mut site.browser, sent[0]), async {
            wait_for_delayed_write(&site.infra).await?;
            ask(&mut other, sent[1]).await
        });
        remove_delay(&site.infra).await?;
        let (first, later) = (first?, later?);
        assert_eq!((first.status, first.body.as_str()), DONE, "{sent:?}");
        if second == DONE {
            assert_eq!((later.status, later.body.as_str()), DONE, "{sent:?}");
        } else {
            let expected = refused(second.0, second.1);
            assert_eq!(refusal(&later), expected, "{sent:?}");
        }
        let after_join = |entries: &[&'static str]| [&[JOINED], entries].concat();
        assert_eq!(site.entries_of(&old).await?, after_join(of_old), "{sent:?}");
        assert_eq!(site.entries_of(&new).await?, after_join(of_new), "{sent:?}");
        let found = site.open_identities(old.machine_id).await?;
        assert_eq!(found, open, "{sent:?}");
        // The report of the new Agent is at one of the two, and an answer that came too late moved nothing.
        let is_continued = of_old.contains(&CONTINUED);
        let reports = (site.reports_of(&old).await?, site.reports_of(&new).await?);
        assert_eq!(reports, (1, i64::from(!is_continued)), "{sent:?}");
    }
    site.stop().await
}

/// The conflict of the new identity is almost saved when Yes comes.
#[tokio::test]
async fn container_yes_waits_for_a_conflict_that_is_almost_saved() -> TestResult {
    let mut site = Site::start("conflict_and_yes").await?;
    let (old, new) = site.reinstalled("web-09").await?;
    let number = new.session.next_number();
    let first = site.outcome_of(&new, &new.session, RENEWAL, number).await?;
    assert_eq!(first, done());
    delay(&site.infra, FIND, 1.0).await?;
    let own = site.infra.url.clone();
    let mut browser = browser_with(&site.infra, &session_secret(&site.browser)?);
    let id = new.machine_id.to_string();
    let (second, answer) = tokio::join!(
        site.outcome_of(&new, &new.session, RENEWAL, number),
        async {
            wait_for_delayed_write(&site.infra).await?;
            decide(&mut browser, &own, &id, Decision::Yes(old.machine_id)).await
        }
    );
    remove_delay(&site.infra).await?;
    assert_eq!(second?, conflict());
    let not_open = refused(409, "replacement_not_open");
    assert_eq!(refusal(&answer?), not_open);
    assert_eq!(site.entries_of(&new).await?, [JOINED, CONFLICT]);
    assert_eq!(site.entries_of(&old).await?, [JOINED]);
    assert_eq!(site.question(&new).await?, None);
    let listed = site.listed_of(&old).await?;
    assert_eq!(listed["conflict_since"], Value::Null, "the old Machine");
    site.assert_works(&old, "after the conflict").await?;
    assert_eq!(site.reports_of(&new).await?, 1);
    site.stop().await
}
