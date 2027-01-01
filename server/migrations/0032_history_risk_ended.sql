-- The words of the History for a person who ends an acceptance, and for the longest time of one with its new number.
ALTER TABLE history.entries
    DROP CONSTRAINT entries_action_check,
    DROP CONSTRAINT entries_accepted_risk_is_whole,
    DROP CONSTRAINT entries_accepted_risk_has_a_machine,
    ADD COLUMN longest_months smallint,
    ADD CONSTRAINT entries_action_check CHECK (action IN ('sign_in', 'sign_out', 'password_set',
        'join_proof_created', 'join_proof_withdrawn', 'server_identity_created', 'machine_joined',
        'agent_revoked', 'machine_removed', 'identity_conflict', 'record_continued', 'replacement_declined',
        'risk_accepted', 'risk_ended', 'acceptance_limit_changed')),
    ADD CONSTRAINT entries_accepted_risk_is_whole CHECK (num_nonnulls(vulnerability_id, reason, until)
        = CASE WHEN action IN ('risk_accepted', 'risk_ended') AND result = 'done' THEN 3 ELSE 0 END),
    ADD CONSTRAINT entries_accepted_risk_has_a_machine
        CHECK (action NOT IN ('risk_accepted', 'risk_ended') OR result <> 'done' OR machine_id IS NOT NULL),
    ADD CONSTRAINT entries_acceptance_limit_has_its_number
        CHECK ((longest_months IS NOT NULL) = (action = 'acceptance_limit_changed' AND result = 'done'));
