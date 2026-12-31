-- A Finding stays after its end: Fixed, then Confirmed, or Closed with its Machine.
ALTER TABLE findings.findings
    -- For `open` and `restart_needed` the day when it opened, and for each other state the day of the state.
    RENAME COLUMN open_since TO since;
ALTER TABLE findings.findings
    DROP CONSTRAINT findings_state_check,
    ADD CONSTRAINT findings_state_check CHECK (state IN ('open', 'restart_needed', 'fixed', 'confirmed', 'closed'));
ALTER TABLE findings.changes
    DROP CONSTRAINT changes_old_state_check,
    ADD CONSTRAINT changes_old_state_check CHECK (old_state IN ('open', 'restart_needed', 'fixed', 'confirmed', 'closed')),
    DROP CONSTRAINT changes_new_state_check,
    ADD CONSTRAINT changes_new_state_check CHECK (new_state IN ('open', 'restart_needed', 'fixed', 'confirmed', 'closed')),
    DROP CONSTRAINT changes_cause_check,
    ADD CONSTRAINT changes_cause_check CHECK (cause IN ('outside_infra', 'new_data', 'machine_removed'));

-- The pages ask for some states of all Machines, and the ended Findings become more and more.
CREATE INDEX findings_by_state ON findings.findings (state);
