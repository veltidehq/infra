//! The identity in a certificate against the one in the database: at each request, and again after a wait.

use std::time::Instant;

use rcgen::{KeyPair, PKCS_ECDSA_P384_SHA384};
use uuid::Uuid;

use super::{
    AT_ONCE, HOLD, RENEWAL, REPORT, SESSION, Site, UNKNOWN, WORK, assert_held, renewed, said,
};
use crate::history::entries;
use crate::running_infra::Answer;
use crate::signer::{Fields, Signer};
use crate::{TestResult, refusal, refused};

const NEXT_GENERATION: &str = "UPDATE machines.identities SET generation = generation + 1";
/// Each question about an identity waits for the end of the transaction with this lock.
const LOCK: &str = "LOCK TABLE machines.identities IN ACCESS EXCLUSIVE MODE";

/// The number of lines that the Server wrote until now.
fn log_lines(site: &Site) -> TestResult<usize> {
    Ok(site.infra.log()?.lines().count())
}

#[tokio::test]
async fn container_another_id_generation_or_key_is_refused() -> TestResult {
    let mut site = Site::start("another_identity").await?;
    let agent = site.join("web-01").await?;
    let other = site.join("web-02").await?;
    let own = Signer::of(&site.infra).await?;
    let new_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let good = Fields::of_an_agent(agent.identity, 1)?;
    let expired = Fields::of_an_expired_agent(agent.identity, 1)?;
    let without_a_name = Fields {
        name: None,
        ..Fields::of_an_agent(agent.identity, 1)?
    };
    let nobody = Uuid::now_v7();
    let name_of = |identity, generation| format!("urn:infra:agent:{identity}:{generation}");
    let unknown = [
        (
            "an ID that nobody has",
            agent.shown_with(&own, &Fields::of_an_agent(nobody, 1)?)?,
            name_of(nobody, 1),
        ),
        (
            "the ID of another Agent",
            agent.shown_with(&own, &Fields::of_an_agent(other.identity, 1)?)?,
            name_of(other.identity, 1),
        ),
        (
            "the ID of the Machine",
            agent.shown_with(&own, &Fields::of_an_agent(agent.machine_id, 1)?)?,
            name_of(agent.machine_id, 1),
        ),
        (
            "the next generation",
            agent.shown_with(&own, &Fields::of_an_agent(agent.identity, 2)?)?,
            name_of(agent.identity, 2),
        ),
        (
            "the generation before",
            agent.shown_with(&own, &Fields::of_an_agent(agent.identity, 0)?)?,
            name_of(agent.identity, 0),
        ),
        (
            "a new key",
            agent.shown_as(&[&own.sign(&good, &new_key)?], &new_key)?,
            name_of(agent.identity, 1),
        ),
        // The check of the identity comes before the one of the end date.
        (
            "a new key, expired",
            agent.shown_as(&[&own.sign(&expired, &new_key)?], &new_key)?,
            name_of(agent.identity, 1),
        ),
        (
            "no name",
            agent.shown_with(&own, &without_a_name)?,
            String::new(),
        ),
    ];
    let before = entries(&site.infra).await?;
    for (name, shown, in_the_log) in &unknown {
        // The last one is no request of the port, and the identity comes before that too.
        for path in [SESSION, WORK, RENEWAL, REPORT, UNKNOWN] {
            let begin = Instant::now();
            let lines = log_lines(&site)?;
            let refusal = site.refusal(shown, path).await?;
            let expected = refused(403, "identity_unknown");
            assert_eq!(refusal, expected, "{name}: {path}");
            let time = begin.elapsed();
            assert!(time < AT_ONCE, "{name}: {path} waited for {time:?}");
            assert_eq!(log_lines(&site)?, lines + 1, "{name}: {path}, the log");
            // The refusal has no entry in the History, so only this line says which identity it was.
            let log = site.infra.log()?;
            let line = log.lines().last().ok_or("no log")?;
            let expected = format!("\"name\":\"{in_the_log}\"");
            assert!(line.contains(&expected), "{name}: {path}: {line}");
        }
    }
    for path in [SESSION, WORK, RENEWAL, REPORT] {
        let answer = site.ask_without_body(&unknown[0].1, path).await?;
        assert_eq!(refusal(&answer), refused(403, "identity_unknown"), "{path}");
    }
    assert_eq!(entries(&site.infra).await?, before, "a refusal");
    // The control: the same signer with the true values.
    let shown = agent.shown_with(&own, &good)?;
    let answer = site
        .ask(Some(&shown), ["POST", RENEWAL], &shown.body())
        .await?;
    renewed(&answer)?;
    site.stop().await
}

#[tokio::test]
async fn container_an_identity_that_changes_while_its_request_waits_is_refused() -> TestResult {
    let mut site = Site::start("changed_identity").await?;
    let agent = site.join("web-01").await?;
    let before = entries(&site.infra).await?;
    let sent = Instant::now();
    let mut waiting = site.begin_work(&agent.shown()?).await?;
    assert_held([&mut waiting], AT_ONCE).await?;
    site.infra.database.change(NEXT_GENERATION).await?;
    let answer = Answer::read(&said(waiting).await?)?;
    assert_eq!(refusal(&answer), refused(403, "identity_unknown"));
    assert!(sent.elapsed() >= HOLD, "the refusal of the first check");
    // The renewal does not give the old generation a new certificate, and does not move it to the new one.
    let renewal = site.refusal(&agent.shown()?, RENEWAL).await?;
    assert_eq!(renewal, refused(403, "identity_unknown"));
    assert_eq!(entries(&site.infra).await?, before, "a refusal");
    site.stop().await
}

const LOCK_SESSIONS: &str = "LOCK TABLE machines.agent_sessions IN ACCESS EXCLUSIVE MODE";

#[tokio::test]
async fn container_a_late_database_gives_not_ready_in_time() -> TestResult {
    let mut site = Site::start("late_identity").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let not_ready = refused(503, "not_ready");
    let sent = Instant::now();
    let mut waiting = site.begin_work(&shown).await?;
    assert_held([&mut waiting], AT_ONCE).await?;

    let mut late = site.infra.database.pool.begin().await?;
    sqlx::query(LOCK).execute(&mut *late).await?;
    for path in [SESSION, WORK, RENEWAL] {
        let begin = Instant::now();
        assert_eq!(site.refusal(&shown, path).await?, not_ready, "{path}");
        let time = begin.elapsed();
        assert!(time < AT_ONCE, "{path}: {time:?}");
    }
    // The first question found the identity, and the second one, after the wait, finds no database in time.
    let answer = Answer::read(&said(waiting).await?)?;
    assert_eq!(refusal(&answer), not_ready, "after the wait");
    let time = sent.elapsed();
    let is_after_the_wait = time >= HOLD && time < HOLD + AT_ONCE;
    assert!(is_after_the_wait, "after the wait: {time:?}");
    late.rollback().await?;
    // The same when only the sessions come late: nothing holds the identity for longer.
    let mut late = site.infra.database.pool.begin().await?;
    sqlx::query(LOCK_SESSIONS).execute(&mut *late).await?;
    for path in [SESSION, WORK, RENEWAL, REPORT] {
        let begin = Instant::now();
        let outcome = site.outcome(&agent, &agent.session, path).await?;
        assert_eq!(outcome, not_ready, "{path}: the session");
        let time = begin.elapsed();
        assert!(time < AT_ONCE, "{path}: {time:?}");
    }
    late.rollback().await?;
    let answer = site
        .ask(Some(&shown), ["POST", RENEWAL], &shown.body())
        .await?;
    renewed(&answer)?;
    site.stop().await
}
