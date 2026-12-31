//! The five states of a Finding, in the order in which they count for a Machine.

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FindingState {
    Open,
    RestartNeeded,
    /// The Machine proved that no vulnerable version is installed or in use.
    Fixed,
    /// It stayed fixed for 24 hours of reports.
    Confirmed,
    /// Somebody removed the Machine, or new Vulnerability Data does not have it any more. Neither proves a fix.
    Closed,
}

/// The states that a Machine has now. Each number without a filter counts only them.
pub const NOW: &[FindingState] = &[FindingState::Open, FindingState::RestartNeeded];

impl FindingState {
    pub const ALL: [Self; 5] = [
        Self::Open,
        Self::RestartNeeded,
        Self::Fixed,
        Self::Confirmed,
        Self::Closed,
    ];

    /// As the database and the contract have it.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::RestartNeeded => "restart_needed",
            Self::Fixed => "fixed",
            Self::Confirmed => "confirmed",
            Self::Closed => "closed",
        }
    }

    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.word() == word)
    }

    /// Why a Closed one ended, in the word of the contract. `None` for each other state.
    pub fn closed_by(self, is_closed_by_data: bool) -> Option<&'static str> {
        let word = if is_closed_by_data {
            "new_data"
        } else {
            "machine_removed"
        };
        (self == Self::Closed).then_some(word)
    }

    pub const fn has_ended(self) -> bool {
        matches!(self, Self::Fixed | Self::Confirmed | Self::Closed)
    }
}
