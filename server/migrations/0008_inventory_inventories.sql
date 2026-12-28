-- The last good report of each Machine. ponytail: one JSON value, because only the page of one Machine reads it. Story 2.2
-- measures and chooses the storage for a search over all Machines.
CREATE SCHEMA inventory;

CREATE TABLE inventory.inventories (
    machine_id uuid PRIMARY KEY REFERENCES machines.machines (id),
    -- When the request with the report arrived, by the clock of the database.
    reported_at timestamptz NOT NULL,
    agent_version text NOT NULL,
    -- `Facts` of the crate `protocol`.
    facts jsonb NOT NULL
);
