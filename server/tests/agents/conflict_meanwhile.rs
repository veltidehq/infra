//! A conflict or a newer session that comes while Infra answers the other Agent: during its wait, during its body, and
//! while Infra saves its report.

use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;

use super::report::good;
use super::saving::wait_for_lock;
use super::session::{Session, conflict, done, outcome, replaced, unknown};
use super::{
    AT_ONCE, Agent, HOLD, RENEWAL, REPORT, ROWS_WITHOUT_SESSIONS, SESSION, Site, WORK, assert_held,
    assert_no_work, said,
};
use crate::TestResult;
use crate::machines::{delay, is_write_delayed, remove_delay, wait_for_delayed_write};
use crate::running_infra::Answer;
use crate::signer::{Fields, Signer};

const REPORTS: &str = "SELECT count(*) FROM inventory.inventories";
/// The report waits before its last check. The opening has the identity at that time, and its commit comes later.
const BOTH_WAIT: &str = "
    CREATE FUNCTION inventory.wait_short() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN PERFORM pg_sleep(0.5); RETURN new; END $$;
    CREATE TRIGGER wait_short BEFORE INSERT ON inventory.inventories
        FOR EACH ROW EXECUTE FUNCTION inventory.wait_short();
    CREATE FUNCTION machines.wait_long() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN PERFORM pg_sleep(1.2); RETURN new; END $$;
    CREATE TRIGGER wait_long BEFORE INSERT ON machines.agent_sessions
        FOR EACH ROW EXECUTE FUNCTION machines.wait_long()";

/// What the other Agent does, and what the first one gets then.
#[derive(Clone, Copy, Debug)]
enum Other {
    MakesAConflict,
    OpensASession,
    /// No Agent, but a person who restores the database from before the session.
    LosesTheSession,
}

impl Other {
    async fn act(self, site: &Site, agent: &Agent) -> TestResult<(u16, String)> {
        match self {
            Self::MakesAConflict => {
                site.make_conflict(agent).await?;
                Ok(conflict())
            }
            Self::OpensASession => {
                site.newer_session(agent).await?;
                Ok(replaced())
            }
            Self::LosesTheSession => {
                let lose = "DELETE FROM machines.agent_sessions";
                site.infra.database.change(lose).await?;
                Ok(unknown())
            }
        }
    }

    /// What the log of the Server says about the request that was there first.
    fn words(self) -> &'static str {
        match self {
            Self::MakesAConflict => "Infra refused an Agent whose identity two Agents use",
            Self::OpensASession => "an Agent opened a newer session during this request",
            Self::LosesTheSession => "Infra lost the session of an Agent during this request",
        }
    }

    fn assert_logged(self, site: &Site, agent: &Agent) -> TestResult {
        let (log, machine) = (site.infra.log()?, agent.machine_id.to_string());
        let is_logged = |line: &str| line.contains(&machine) && line.contains(self.words());
        assert!(log.lines().any(is_logged), "{self:?}: {log}");
        Ok(())
    }
}

const OTHERS: [Other; 3] = [
    Other::MakesAConflict,
    Other::OpensASession,
    Other::LosesTheSession,
];

#[tokio::test]
async fn container_a_request_that_waits_for_work_ends_with_the_conflict() -> TestResult {
    let mut site = Site::start("conflict_and_waiting").await?;
    let agent = site.join("web-01").await?;
    let other = site.join("web-02").await?;
    let sent = Instant::now();
    let mut waiting = site.begin_work(&agent.shown()?).await?;
    let mut of_the_other = site.begin_work(&other.shown()?).await?;
    assert_held([&mut waiting, &mut of_the_other], AT_ONCE / 5).await?;
    site.make_conflict(&agent).await?;
    let answer = Answer::read(&said(waiting).await?)?;
    assert_eq!(outcome(&answer), conflict());
    let time = sent.elapsed();
    let is_after_the_wait = (HOLD..HOLD + AT_ONCE).contains(&time);
    assert!(is_after_the_wait, "the refusal came after {time:?}");
    assert_no_work(&Answer::read(&said(of_the_other).await?)?, false)?;
    site.stop().await
}

#[tokio::test]
async fn container_a_request_with_a_slow_body_gets_nothing_after_the_conflict() -> TestResult {
    let mut site = Site::start("conflict_and_slow").await?;
    let own = Signer::of(&site.infra).await?;
    let small: fn(&Agent) -> String = |agent| agent.session.body();
    let opening: fn(&Agent) -> String = |_| Session::new().body();
    let report: fn(&Agent) -> String = |agent| good(agent).to_string();
    let unreadable: fn(&Agent) -> String = |_| "{}".to_owned();
    let cases = [
        ("another opening", SESSION, small, false),
        ("a new session", SESSION, opening, false),
        ("work", WORK, small, false),
        ("a renewal", RENEWAL, small, false),
        ("a renewal after the end", RENEWAL, small, true),
        (
            "a renewal in no session, after the end",
            RENEWAL,
            opening,
            true,
        ),
        ("a report", REPORT, report, false),
        // Without the conflict, the answer to each of these bodies is 400.
        ("no good report", REPORT, small, false),
        ("no good opening", SESSION, unreadable, false),
        ("no good request for work", WORK, unreadable, false),
        ("no good renewal", RENEWAL, unreadable, false),
    ];
    for (name, path, body_of, is_expired) in cases {
        let agent = site.join_only("web-01").await?;
        let shown = if is_expired {
            agent.shown_with(&own, &Fields::of_an_expired_agent(agent.identity, 1)?)?
        } else {
            agent.shown()?
        };
        let whole = body_of(&agent);
        let (mut stream, rest) = site.begin_slowly(&shown, path, &whole).await?;
        site.make_conflict(&agent).await?;
        let rows = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await?;
        stream.write_all(rest.as_bytes()).await?;
        stream.flush().await?;
        let answer = Answer::read(&said(stream).await?)?;
        assert_eq!(outcome(&answer), conflict(), "{name}");
        let is_same = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await? == rows;
        assert!(is_same, "{name}: a row changed");
    }
    site.stop().await
}

/// It comes while the Server looks whether a report is due, so after the body and before the answer.
#[tokio::test]
async fn container_no_work_after_a_second_agent_during_the_last_question() -> TestResult {
    let mut site = Site::start("conflict_and_asking").await?;
    for other in OTHERS {
        let agent = site.join_only("web-01").await?;
        let mut lock = site.infra.database.pool.begin().await?;
        sqlx::raw_sql("LOCK TABLE inventory.inventories IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await?;
        let stream = site.begin_work(&agent.shown()?).await?;
        wait_for_lock(&site.infra).await?;
        let expected = other.act(&site, &agent).await?;
        lock.rollback().await?;
        let answer = Answer::read(&said(stream).await?)?;
        assert_eq!(outcome(&answer), expected, "{other:?}");
        other.assert_logged(&site, &agent)?;
    }
    site.stop().await
}

/// The report passed its first check. The other Agent comes while the Server saves it, and neither waits for the other one.
#[tokio::test]
async fn container_no_report_is_saved_after_a_second_agent() -> TestResult {
    let mut site = Site::start("conflict_and_saving").await?;
    for other in OTHERS {
        for write in [
            "INSERT ON inventory.inventories",
            // Now the report also has the row of the Machine, which the entry of the conflict names.
            "UPDATE OF last_reported_at ON machines.machines",
        ] {
            let agent = site.join_only("web-01").await?;
            delay(&site.infra, write, 1.5).await?;
            let shown = agent.shown()?;
            let report = good(&agent).to_string();
            let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
            wait_for_delayed_write(&site.infra).await?;
            let expected = other.act(&site, &agent).await?;
            let is_saving = is_write_delayed(&site.infra).await?;
            assert!(is_saving, "{other:?} waited for the report: {write}");
            let answer = Answer::read(&said(stream).await?)?;
            assert_eq!(outcome(&answer), expected, "{other:?}: {write}");
            other.assert_logged(&site, &agent)?;
            let saved = site.infra.database.number(REPORTS).await?;
            assert_eq!(saved, 0, "{other:?}: {write}");
            remove_delay(&site.infra).await?;
        }
    }
    site.stop().await
}

/// The last check of the report waits for the opening. Then it must see the new session, and not the state from before its wait.
#[tokio::test]
async fn container_a_report_waits_for_an_opening_that_is_almost_saved() -> TestResult {
    let mut site = Site::start("almost_opened").await?;
    let agent = site.join_only("web-01").await?;
    let pool = &site.infra.database.pool;
    sqlx::raw_sql(BOTH_WAIT).execute(pool).await?;
    let shown = agent.shown()?;
    let report = good(&agent).to_string();
    let stream = site.begin(Some(&shown), ["POST", REPORT], &report).await?;
    wait_for_delayed_write(&site.infra).await?;
    let begin = Instant::now();
    let newer = Session::new();
    let opened = site.outcome(&agent, &newer, SESSION).await?;
    assert_eq!(opened, done());
    let time = begin.elapsed();
    assert!(time >= Duration::from_millis(1200), "no wait: {time:?}");
    let answer = Answer::read(&said(stream).await?)?;
    assert_eq!(outcome(&answer), replaced());
    assert_eq!(site.infra.database.number(REPORTS).await?, 0);
    site.stop().await
}
