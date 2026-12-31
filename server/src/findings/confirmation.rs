//! What a Fixed Finding waits for: 24 hours of reports, from the fix or from the last new start of the wait.

use serde::Serialize;

use super::finding::Finding;
use super::state::FindingState;
use crate::machines::Wait;

#[derive(Debug, PartialEq, Serialize)]
pub struct Confirmation {
    /// The day of the fix, or of the first report after a gap or a new installation.
    waits_since: String,
    /// Why no report comes, in the word of the contract. `None` while the Machine reports.
    stopped_by: Option<String>,
}

impl Confirmation {
    /// `since` is the day of the fix. Both times have the same form, so the order of the texts is the order of the times.
    pub fn new(since: &str, wait: &Wait) -> Self {
        let restarted = wait.reporting_since.as_deref().unwrap_or(since);
        Self {
            waits_since: since.max(restarted).to_owned(),
            stopped_by: wait.stopped_by.clone(),
        }
    }

    /// `None` for each Finding that is not Fixed.
    pub fn of(finding: &Finding, wait: &Wait) -> Option<Self> {
        let is_fixed = finding.state == FindingState::Fixed;
        is_fixed.then(|| Self::new(&finding.since, wait))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_begins_with_the_later_one_of_the_fix_and_the_first_report() {
        let waits_since = |reporting_since: Option<&str>| {
            let wait = Wait {
                reporting_since: reporting_since.map(str::to_owned),
                stopped_by: None,
            };
            Confirmation::new("2026-12-24T10:00:00.000000Z", &wait).waits_since
        };
        let fixed = "2026-12-24T10:00:00.000000Z";
        assert_eq!(waits_since(None), fixed);
        assert_eq!(waits_since(Some("2026-12-01T09:00:00.000000Z")), fixed);
        let later = "2026-12-26T09:00:00.000000Z";
        assert_eq!(waits_since(Some(later)), later);
    }
}
