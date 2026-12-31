-- The last Inventory of each Machine that Infra evaluated. New data comes first with this one, also when a newer report is there already.
-- Without a row, the first evaluation after this version writes it.
CREATE TABLE inventory.evaluated (
    machine_id uuid PRIMARY KEY REFERENCES machines.machines (id),
    -- The time of the report that had these facts last.
    reported_at timestamptz NOT NULL,
    -- `Facts` of the crate `protocol`.
    facts jsonb NOT NULL
);
