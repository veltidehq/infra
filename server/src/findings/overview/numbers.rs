//! The numbers of an overview: of each Machine, and of each severity.

use super::{Group, Overview, Same, Vulnerability};
use crate::vulndata::Severity;

/// The Findings of one Machine that count.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Numbers {
    /// Critical or actively exploited.
    pub attention: usize,
    pub findings: usize,
}

impl Overview {
    /// The numbers of each Machine, by its place, from the vulnerabilities that `is_chosen` takes.
    pub fn of_machines(
        &self,
        number: usize,
        is_chosen: impl Fn(&Vulnerability) -> bool,
    ) -> Vec<Numbers> {
        let mut all = vec![Numbers::default(); number];
        let same = |one: &Same, next: &Same| one.vulnerability == next.vulnerability;
        let parts = self
            .vulnerabilities
            .iter()
            .zip(self.findings.chunk_by(same));
        for (_, findings) in parts.filter(|(vulnerability, _)| is_chosen(vulnerability)) {
            for one in findings {
                let needs_attention = !one.state.has_ended()
                    && Group::with(one.severity, one.is_exploited) <= Group::Critical;
                for place in self.machines[one.machines].places() {
                    all[place].findings += 1;
                    all[place].attention += usize::from(needs_attention);
                }
            }
        }
        all
    }

    /// NOTE: from the Findings, because the filter takes each one by its own severity, and a vulnerability has only its highest one.
    pub fn with_severity(&self, severity: Severity) -> usize {
        self.number_of(|one| one.severity == severity)
    }

    /// Each of them counts in its severity too.
    pub fn exploited(&self) -> usize {
        self.number_of(|one| one.is_exploited)
    }

    fn number_of(&self, is_one: impl Fn(&Same) -> bool) -> usize {
        let own = self.findings.iter().filter(|one| is_one(one));
        own.map(|one| self.machines[one.machines].len()).sum()
    }
}
