-- The sessions of each Agent. With them, Infra finds a second Agent that uses the same identity.
ALTER TABLE machines.identities
    -- When Infra found the second Agent. On the identity and not on the Machine, because a Machine can get a new one later.
    ADD COLUMN conflict_at timestamptz;

-- One start of an Agent. The Agent makes the ID, so the same one of two identities is two sessions.
CREATE TABLE machines.agent_sessions (
    identity_id uuid NOT NULL REFERENCES machines.identities (id),
    id uuid NOT NULL,
    opened_at timestamptz NOT NULL,
    -- When the directly next session opened. Later ones do not change it.
    -- NOTE: it can be before `opened_at`, after somebody corrected the clock of the database.
    replaced_at timestamptz,
    -- The highest numbers of its requests.
    used_numbers bigint[] NOT NULL,
    PRIMARY KEY (identity_id, id)
);

CREATE UNIQUE INDEX agent_sessions_one_newest ON machines.agent_sessions (identity_id) WHERE replaced_at IS NULL;
