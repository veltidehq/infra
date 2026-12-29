//! The command `run`: opens a session, asks the Server for work again and again, sends a report when it is due, and renews the certificate.

mod log;
mod session;

use std::convert::Infallible;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use aws_lc_rs::rand;
use infra_protocol::{Operation, Report};
use reqwest::StatusCode;

use crate::facts;
use crate::identity::{self, Folder, Identity};
use crate::link::{self, Limits, Link};
use log::Log;
use session::Session;

/// After a good answer without work.
const PAUSE: Duration = Duration::from_secs(1);
/// The longest wait after the first failure. Each further one in a row doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(5 * 60);

#[derive(Debug)]
pub enum Error {
    Identity(identity::Error),
    Link(link::Error),
    /// Another part of this program made the log already.
    NoLog,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(error) => error.fmt(formatter),
            Self::Link(error) => error.fmt(formatter),
            Self::NoLog => formatter.write_str("The Agent cannot start its log."),
        }
    }
}

impl std::error::Error for Error {}

/// Why the Server has no new report.
#[derive(Debug)]
enum ReportError {
    Facts(facts::Error),
    Link(link::Error),
}

impl fmt::Display for ReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Facts(error) => error.fmt(formatter),
            Self::Link(error) => error.fmt(formatter),
        }
    }
}

/// Runs until the end of the program. Only a failure of the start returns.
pub async fn run(path: &Path) -> Result<Infallible, Error> {
    let mut agent = Agent::open(path, Limits::of_an_agent())?;
    log::start(&agent.identity.machine_id).map_err(|_| Error::NoLog)?;
    let mut log = Log::default();
    loop {
        let wait = agent.step(&mut log).await;
        tokio::time::sleep(wait).await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Next {
    /// Before all others, because Infra answers them only in an open session.
    Session,
    Work,
    /// A renewal can be due too. It comes after the report, so that neither of them waits for the success of the other.
    Report {
        is_renewal_due: bool,
    },
    Renewal,
}

struct Agent {
    /// Its lock keeps each other Agent away while this one lives.
    folder: Folder,
    identity: Identity,
    link: Link,
    limits: Limits,
    next: Next,
    session: Session,
    /// Failures since the last request without work or the last report that arrived.
    /// NOTE: a due report and an opening end no row, or an Agent whose next request fails each time would ask without a pause.
    failures: u32,
    /// The Server gave the certificate and did not accept it for work yet.
    is_new: bool,
}

impl Agent {
    fn open(path: &Path, limits: Limits) -> Result<Self, Error> {
        let (folder, identity) = Folder::open_joined(path).map_err(Error::Identity)?;
        let link = connect(&identity, limits).map_err(Error::Link)?;
        Ok(Self {
            folder,
            identity,
            link,
            limits,
            next: Next::Session,
            session: Session::new(),
            failures: 0,
            is_new: false,
        })
    }

    /// Sends one request and gives the time to wait before the next one.
    async fn step(&mut self, log: &mut Log) -> Duration {
        match self.next {
            Next::Session => match self.open_session().await {
                Ok(()) => {
                    self.next = Next::Work;
                    Duration::ZERO
                }
                Err(error) => self.wait_without_work(&error, log),
            },
            Next::Work => match self.ask_for_work().await {
                Ok(next) => {
                    log.connected();
                    self.is_new = false;
                    self.next = next;
                    if matches!(next, Next::Report { .. }) {
                        return Duration::ZERO;
                    }
                    self.failures = 0;
                    PAUSE
                }
                Err(error) => self.wait_without_work(&error, log),
            },
            Next::Report { is_renewal_due } => {
                self.next = after(is_renewal_due);
                match self.report().await {
                    Ok(()) => {
                        log.reported();
                        self.failures = 0;
                        PAUSE
                    }
                    Err(error) => {
                        log.not_reported(&error);
                        if let ReportError::Link(error) = &error {
                            self.leave_unknown_session(error);
                        }
                        self.wait_after_failure()
                    }
                }
            }
            Next::Renewal => {
                self.next = self.after_renewal();
                match self.renew().await {
                    Ok(saved) => {
                        log.renewed(saved);
                        self.is_new = true;
                        Duration::ZERO
                    }
                    Err(error) => {
                        log.not_renewed(&error);
                        self.leave_unknown_session(&error);
                        self.wait_after_failure()
                    }
                }
            }
        }
    }

    /// After an opening or a request for work that failed.
    fn wait_without_work(&mut self, error: &link::Error, log: &mut Log) -> Duration {
        log.not_connected(error);
        self.leave_unknown_session(error);
        if matches!(error, link::Error::CertificateExpired) {
            self.next = Next::Renewal;
            // Directly after a renewal, another one does not help, so this must not go round without a wait.
            if !self.is_new {
                return Duration::ZERO;
            }
        }
        self.wait_after_failure()
    }

    /// NOTE: only for this error. After each other refusal, a new session would hide a second Agent.
    fn leave_unknown_session(&mut self, error: &link::Error) {
        if matches!(error, link::Error::SessionUnknown) {
            self.session = Session::new();
            self.next = Next::Session;
        }
    }

    fn after_renewal(&self) -> Next {
        if self.session.is_open {
            Next::Work
        } else {
            Next::Session
        }
    }

    async fn open_session(&mut self) -> Result<(), link::Error> {
        let request = self.session.next_request();
        self.link.open_session(&request).await?;
        self.session.is_open = true;
        Ok(())
    }

    /// Gives what to do after the answer. This version knows the words of all operations and can only report.
    async fn ask_for_work(&mut self) -> Result<Next, link::Error> {
        let request = self.session.next_request();
        let answer = self.link.ask_for_work(&request).await?;
        let is_renewal_due = answer.is_renewal_due;
        match answer.operation {
            None => Ok(after(is_renewal_due)),
            Some(Operation::Report) => Ok(Next::Report { is_renewal_due }),
            Some(
                Operation::Update
                | Operation::Reboot
                | Operation::RunScript
                | Operation::UpgradeAgent,
            ) => Err(link::Error::UnknownAnswer(StatusCode::OK)),
        }
    }

    async fn report(&mut self) -> Result<(), ReportError> {
        let facts = facts::collect().await.map_err(ReportError::Facts)?;
        let request = self.session.next_request();
        let report = Report {
            protocol_version: request.protocol_version,
            session_id: request.session_id,
            request_number: request.request_number,
            machine_id: self.identity.machine_id.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            facts,
        };
        let sent = self.link.report(&report).await;
        sent.map(drop).map_err(ReportError::Link)
    }

    /// Goes on with the new certificate, also when the file keeps the old one. Gives whether the file has the new one.
    async fn renew(&mut self) -> Result<Result<(), identity::Error>, link::Error> {
        let request = self.session.next_request();
        let answer = self.link.renew(&request).await?;
        let identity = Identity {
            certificate: answer.certificate,
            ..self.identity.clone()
        };
        self.link = connect(&identity, self.limits)?;
        self.identity = identity;
        Ok(self.folder.replace(&self.identity))
    }

    fn wait_after_failure(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let mut chance = [0; 4];
        // Without random numbers, the wait is the shortest one that is permitted.
        let _ = rand::fill(&mut chance);
        wait(self.failures, u32::from_ne_bytes(chance))
    }
}

fn after(is_renewal_due: bool) -> Next {
    if is_renewal_due {
        Next::Renewal
    } else {
        Next::Work
    }
}

/// An identity that does not fit together is an answer that the Agent refuses: the file had a good one at the start.
fn connect(identity: &Identity, limits: Limits) -> Result<Link, link::Error> {
    let own = identity.open();
    Link::new(
        own.ok_or(link::Error::UnknownAnswer(StatusCode::OK))?,
        limits,
    )
}

/// The time after this number of failures in a row: between half of the longest wait and all of it, as `chance` says.
/// So many Agents that lost their Server together do not come back together.
fn wait(failures: u32, chance: u32) -> Duration {
    let doubled = 1_u32.checked_shl(failures.saturating_sub(1));
    let longest = doubled.map_or(LONGEST_WAIT, |times| FIRST_WAIT.saturating_mul(times));
    let half = longest.min(LONGEST_WAIT) / 2;
    half + half.mul_f64(f64::from(chance) / f64::from(u32::MAX))
}

#[cfg(test)]
mod tests;
