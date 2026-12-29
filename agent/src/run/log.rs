//! The log of `run`: JSON on the standard error, one line for each change and not one for each try.

use std::panic::{self, PanicHookInfo};

use tracing::subscriber::{SetGlobalDefaultError, set_global_default};
use tracing::{Level, error, info, info_span, warn};
use tracing_subscriber::Layer;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{fmt, registry};

use super::ReportError;
use crate::{identity, link};

/// Each line has the ID of the Machine.
/// NOTE: only lines of this program, because the ones of `hyper` and `rustls` can have a part of a request.
pub fn start(machine_id: &str) -> Result<(), SetGlobalDefaultError> {
    // Without this, a panic writes a line that is not JSON.
    panic::set_hook(Box::new(note_panic));
    let lines = fmt::layer()
        .json()
        .flatten_event(true)
        .with_span_list(false)
        .with_writer(std::io::stderr);
    let own = Targets::new().with_target(env!("CARGO_CRATE_NAME"), Level::INFO);
    set_global_default(registry().with(lines.with_filter(own)))?;
    // It never ends, because the program has only this one task and this one Machine.
    std::mem::forget(info_span!("agent", machine_id).entered());
    Ok(())
}

/// NOTE: only its place, because its text can have an answer.
fn note_panic(panic: &PanicHookInfo<'_>) {
    let place = panic.location().map(ToString::to_string);
    error!(place, "a part of the Agent failed");
}

/// What the log said last, so that it says each state one time.
#[derive(Default)]
pub struct Log {
    /// `None` before the first answer, and an empty cause while the connection works.
    connection: Option<String>,
    renewal: Option<String>,
    report: Option<String>,
}

impl Log {
    pub fn connected(&mut self) {
        if is_other(&mut self.connection, String::new()) {
            info!("the Agent is connected to Infra");
        }
    }

    pub fn not_connected(&mut self, error: &link::Error) {
        let cause = error.to_string();
        if is_other(&mut self.connection, cause.clone()) {
            warn!(cause, "the Agent is not connected to Infra and tries again");
        }
    }

    /// A state of its own, because the connection can work while each renewal fails.
    pub fn not_renewed(&mut self, error: &link::Error) {
        if matches!(error, link::Error::IdentityConflict) {
            return self.not_connected(error);
        }
        let cause = error.to_string();
        if is_other(&mut self.renewal, cause.clone()) {
            warn!(cause, "the Agent has no new certificate and tries again");
        }
    }

    /// NOTE: one line for the first report, and not one for each hour.
    pub fn reported(&mut self) {
        if is_other(&mut self.report, String::new()) {
            info!("Infra has a report of this Machine");
        }
    }

    /// A state of its own too, because a refused report does not end the connection.
    /// NOTE: a conflict ends everything, so it is a state of the connection. Else each kind of request says it again.
    pub fn not_reported(&mut self, error: &ReportError) {
        if let ReportError::Link(error @ link::Error::IdentityConflict) = error {
            return self.not_connected(error);
        }
        let cause = error.to_string();
        if is_other(&mut self.report, cause.clone()) {
            warn!(
                cause,
                "Infra has no new report of this Machine and the Agent tries again"
            );
        }
    }

    pub fn renewed(&mut self, saved: Result<(), identity::Error>) {
        self.renewal = None;
        match saved {
            Ok(()) => info!("the Agent has a new certificate"),
            Err(error) => error!(
                cause = %error,
                "the Agent has a new certificate only until its end, because it cannot save it"
            ),
        }
    }
}

fn is_other(last: &mut Option<String>, now: String) -> bool {
    let is_other = last.as_ref() != Some(&now);
    *last = Some(now);
    is_other
}

#[cfg(test)]
pub mod tests;
