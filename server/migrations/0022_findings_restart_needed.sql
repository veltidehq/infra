-- A Finding whose fix is installed, while a process still uses the old version. Its packages also have `in_use`: that version, and
-- what must start again.
ALTER TABLE findings.findings
    DROP CONSTRAINT findings_state_check,
    ADD CONSTRAINT findings_state_check CHECK (state IN ('open', 'restart_needed'));
ALTER TABLE findings.changes
    DROP CONSTRAINT changes_old_state_check,
    ADD CONSTRAINT changes_old_state_check CHECK (old_state IN ('open', 'restart_needed')),
    DROP CONSTRAINT changes_new_state_check,
    ADD CONSTRAINT changes_new_state_check CHECK (new_state IN ('open', 'restart_needed'));
