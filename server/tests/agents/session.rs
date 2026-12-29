//! What a pretend Agent says about itself in each request: its certificate, its session and the number of the request. And
//! what such a request gets.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rcgen::KeyPair;
use rustls::sign::CertifiedKey;
use serde_json::json;
use uuid::Uuid;

use super::report::good_in;
use super::{Agent, RENEWAL, REPORT, SESSION, Site};
use crate::pretend_agent::shown;
use crate::running_infra::Answer;
use crate::signer::{Fields, Signer};
use crate::{TestResult, refusal, refused};

/// One start of an Agent. Its clones count together, as the requests of one program do.
#[derive(Clone)]
pub struct Session {
    pub id: Uuid,
    last_number: Arc<AtomicI64>,
}

impl Session {
    pub fn new() -> Self {
        Self {
            id: Uuid::now_v7(),
            last_number: Arc::default(),
        }
    }

    /// The number of the next request. Each call gives another one.
    pub fn next_number(&self) -> i64 {
        self.last_number.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// The same session with this number, for a request that a test chooses itself.
    pub fn body_with(&self, number: i64) -> String {
        json!({"protocol_version": 1, "session_id": self.id.to_string(), "request_number": number})
            .to_string()
    }

    /// What an Agent of version 1 sends to open a session, for work and for a renewal.
    pub fn body(&self) -> String {
        self.body_with(self.next_number())
    }
}

/// The certificate that a client shows, with the session of its requests.
#[derive(Clone)]
pub struct Shown {
    pub certificate: CertifiedKey,
    pub session: Session,
}

impl Shown {
    pub fn body(&self) -> String {
        self.session.body()
    }

    /// The same certificate in another session, as after a new start or on a second Machine.
    pub fn within(&self, session: &Session) -> Self {
        Self {
            session: session.clone(),
            ..self.clone()
        }
    }
}

impl Agent {
    pub fn shown(&self) -> TestResult<Shown> {
        self.shown_as(&[&self.certificate], &self.key)
    }

    /// The key of this Agent with another certificate.
    pub fn shown_with(&self, signer: &Signer, fields: &Fields) -> TestResult<Shown> {
        self.shown_as(&[&signer.sign(fields, &self.key)?], &self.key)
    }

    /// Other certificates and possibly another key, in the session of this Agent.
    pub fn shown_as(&self, chain: &[&[u8]], key: &KeyPair) -> TestResult<Shown> {
        Ok(Shown {
            certificate: shown(chain, key)?,
            session: self.session.clone(),
        })
    }
}

impl Site {
    /// The first request of an Agent after its start.
    pub async fn open(&self, shown: &Shown) -> TestResult<Answer> {
        self.ask(Some(shown), ["POST", SESSION], &shown.body())
            .await
    }
}

const SET_REPLACED: &str = "UPDATE machines.agent_sessions
    SET opened_at = least(opened_at, now() - make_interval(secs => $1)), replaced_at = now() - make_interval(secs => $1)
    WHERE id = $2 AND replaced_at IS NOT NULL";

/// What a request got. NOTE: never the body of a good answer, because a certificate can be in it.
pub fn outcome(answer: &Answer) -> (u16, String) {
    if answer.status == 200 {
        done()
    } else {
        refusal(answer)
    }
}

pub fn done() -> (u16, String) {
    refused(200, "done")
}

pub fn replaced() -> (u16, String) {
    refused(409, "session_replaced")
}

pub fn unknown() -> (u16, String) {
    refused(409, "session_unknown")
}

pub fn conflict() -> (u16, String) {
    refused(403, "identity_conflict")
}

impl Site {
    /// One more request in this session, and what it gets.
    pub async fn outcome(
        &self,
        agent: &Agent,
        session: &Session,
        path: &str,
    ) -> TestResult<(u16, String)> {
        let number = session.next_number();
        self.outcome_of(agent, session, path, number).await
    }

    /// The same with a number that the test chooses.
    pub async fn outcome_of(
        &self,
        agent: &Agent,
        session: &Session,
        path: &str,
        number: i64,
    ) -> TestResult<(u16, String)> {
        let body = if path == REPORT {
            let mut report = good_in(agent, session);
            report["request_number"] = json!(number);
            report.to_string()
        } else {
            session.body_with(number)
        };
        let shown = agent.shown()?.within(session);
        Ok(outcome(
            &self.ask(Some(&shown), ["POST", path], &body).await?,
        ))
    }

    /// The same, and the log of the Server has exactly one new line for it, with the Machine and these words.
    pub async fn logged_outcome(
        &self,
        agent: &Agent,
        session: &Session,
        path: &str,
        words: &str,
    ) -> TestResult<(u16, String)> {
        let before = self.infra.log()?;
        let outcome = self.outcome(agent, session, path).await?;
        let log = self.infra.log()?;
        let new = log.strip_prefix(&before).ok_or("a new log")?;
        assert_eq!(new.lines().count(), 1, "{path}: {new}");
        let machine = agent.machine_id.to_string();
        let has_both = new.contains(&machine) && new.contains(words);
        assert!(has_both, "{path}: {new}");
        Ok(outcome)
    }

    /// A new session of this Agent, which is the newest one now.
    pub async fn newer_session(&self, agent: &Agent) -> TestResult<Session> {
        let newer = Session::new();
        assert_eq!(self.outcome(agent, &newer, SESSION).await?, done());
        Ok(newer)
    }

    /// As when the next session opened so many seconds ago. A time in the future has a minus.
    pub async fn set_replaced(&self, session: &Session, seconds: i32) -> TestResult {
        let set = sqlx::query(SET_REPLACED).bind(f64::from(seconds));
        let changed = set.bind(session.id).execute(&self.infra.database.pool);
        assert_eq!(changed.await?.rows_affected(), 1, "no older session");
        Ok(())
    }

    /// Two requests of one session with the same number, as a second Machine with a copy of the memory sends them.
    pub async fn make_conflict(&self, agent: &Agent) -> TestResult {
        let number = agent.session.next_number();
        for expected in [done(), conflict()] {
            let outcome = self.outcome_of(agent, &agent.session, RENEWAL, number);
            assert_eq!(outcome.await?, expected);
        }
        Ok(())
    }
}
