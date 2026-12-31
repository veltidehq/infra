-- The word of the History for an accepted risk, with its vulnerability, its reason and its end date.
ALTER TABLE history.entries
    DROP CONSTRAINT entries_action_check,
    ADD CONSTRAINT entries_action_check CHECK (action IN ('sign_in', 'sign_out', 'password_set',
        'join_proof_created', 'join_proof_withdrawn', 'server_identity_created', 'machine_joined',
        'agent_revoked', 'machine_removed', 'identity_conflict', 'record_continued', 'replacement_declined',
        'risk_accepted')),
    ADD COLUMN vulnerability_id text,
    ADD COLUMN reason text,
    ADD COLUMN until date,
    -- Nobody can add one of them to an entry later, so an accepted risk has all of them and its Machine.
    ADD CONSTRAINT entries_accepted_risk_is_whole CHECK (num_nonnulls(vulnerability_id, reason, until)
        = CASE WHEN action = 'risk_accepted' AND result = 'done' THEN 3 ELSE 0 END),
    ADD CONSTRAINT entries_accepted_risk_has_a_machine
        CHECK (action <> 'risk_accepted' OR result <> 'done' OR machine_id IS NOT NULL);
