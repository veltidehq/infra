//! One match at a time for each Machine, so that many reports of one Machine cannot take the place of the others.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use uuid::Uuid;

/// Each Machine whose match runs now, and whether something new came for it since the match began.
#[derive(Clone, Default)]
pub struct Turns(Arc<Mutex<BTreeMap<Uuid, bool>>>);

/// The match of one Machine. A failure in the middle also ends it.
pub struct Turn {
    turns: Turns,
    machine: Uuid,
    has_ended: bool,
}

impl Turns {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Uuid, bool>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` when a match of this Machine runs already. That one then begins again at its end.
    pub fn begin(&self, machine: Uuid) -> Option<Turn> {
        let mut turns = self.lock();
        if let Some(has_news) = turns.get_mut(&machine) {
            *has_news = true;
            return None;
        }
        turns.insert(machine, false);
        let turns = self.clone();
        Some(Turn {
            turns,
            machine,
            has_ended: false,
        })
    }
}

impl Turn {
    /// Whether something new came, so that the match must begin again. Else the turn has ended.
    pub fn has_news(&mut self) -> bool {
        let mut turns = self.turns.lock();
        let has_news = turns.get_mut(&self.machine).is_some_and(std::mem::take);
        if !has_news {
            // NOTE: below the same lock as the question, or something new between the two gets lost.
            turns.remove(&self.machine);
            self.has_ended = true;
        }
        has_news
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        // After its end, the Machine can already have the next turn.
        if !self.has_ended {
            self.turns.lock().remove(&self.machine);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_has_one_match_and_no_report_gets_lost() {
        let turns = Turns::default();
        let [one, other] = [Uuid::now_v7(), Uuid::now_v7()];
        let mut turn = turns.begin(one).unwrap();
        assert!(turns.begin(other).is_some());
        // Many reports during the match are one more match.
        assert!(turns.begin(one).is_none());
        assert!(turns.begin(one).is_none());
        assert!(turn.has_news());
        assert!(!turn.has_news());
        // The end of the older turn does not end the next one.
        let next = turns.begin(one).unwrap();
        drop(turn);
        assert!(turns.begin(one).is_none());
        // A failure ends a turn too.
        drop(next);
        assert!(turns.lock().is_empty());
    }
}
