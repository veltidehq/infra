//! The session of one start of the Agent, and the number of each of its requests.

use infra_protocol::{AgentRequest, PROTOCOL_VERSION};
use uuid::Uuid;

/// This start of the Agent. Infra finds a second Agent with the same identity by it.
pub struct Session {
    id: Uuid,
    last_number: u64,
    /// Infra answered the opening.
    pub is_open: bool,
}

impl Session {
    pub fn new() -> Self {
        Self {
            id: Uuid::now_v7(),
            last_number: 0,
            is_open: false,
        }
    }

    /// Each try is a request of its own, because Infra possibly read the one before and only its answer got lost.
    pub fn next_request(&mut self) -> AgentRequest {
        self.last_number += 1;
        AgentRequest {
            protocol_version: PROTOCOL_VERSION,
            session_id: self.id.to_string(),
            request_number: self.last_number,
        }
    }
}
