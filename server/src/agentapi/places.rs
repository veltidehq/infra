//! How many connections the Agent port takes: together without a certificate, and for each Agent.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Semaphore;

use crate::machines::AgentName;

/// Without a certificate, or before the end of the handshake. The next one waits in the queue of the system.
pub const CONNECTIONS: usize = 100;
/// The next one is closed without an answer.
pub const CONNECTIONS_OF_AN_AGENT: usize = 10;

/// Counts for its limit until the last owner is gone, which is the connection or the join on it.
pub type Place = Arc<dyn Send + Sync>;
/// `None` counts the certificates without the name of an Agent.
type Counts = Mutex<HashMap<Option<AgentName>, usize>>;

#[derive(Clone)]
pub struct Places {
    pub open: Arc<Semaphore>,
    of_agents: Arc<Counts>,
}

impl Default for Places {
    fn default() -> Self {
        Self {
            open: Arc::new(Semaphore::new(CONNECTIONS)),
            of_agents: Arc::default(),
        }
    }
}

impl Places {
    /// `None` when this Agent has all of its connections already.
    pub fn of_agent(&self, name: Option<AgentName>) -> Option<Place> {
        let mut counts = self
            .of_agents
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(name).or_default();
        if *count >= CONNECTIONS_OF_AN_AGENT {
            return None;
        }
        *count += 1;
        let counts = self.of_agents.clone();
        Some(Arc::new(PlaceOfAgent { name, counts }))
    }
}

struct PlaceOfAgent {
    name: Option<AgentName>,
    counts: Arc<Counts>,
}

impl Drop for PlaceOfAgent {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.name) {
            *count -= 1;
            // Else the memory keeps each Agent that ever connected.
            if *count == 0 {
                counts.remove(&self.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn each_agent_has_its_own_places_and_gives_them_back() {
        let places = Places::default();
        let [one, other] = [1, 2].map(|generation| {
            Some(AgentName {
                identity: Uuid::nil(),
                generation,
            })
        });
        let mut taken: Vec<_> = (0..CONNECTIONS_OF_AN_AGENT)
            .map(|_| places.of_agent(one).unwrap())
            .collect();
        assert!(places.of_agent(one).is_none());
        assert!(places.of_agent(other).is_some());
        // A join on the connection keeps the place too.
        let of_a_join = taken.last().cloned();
        taken.pop();
        assert!(places.of_agent(one).is_none());
        drop(of_a_join);
        assert!(places.of_agent(one).is_some());
        drop(taken);
        assert!(places.of_agents.lock().unwrap().is_empty());
    }
}
