-- The word of the History for two Agents with one identity.
ALTER TABLE history.entries
    DROP CONSTRAINT entries_action_check,
    ADD CONSTRAINT entries_action_check CHECK (action IN ('sign_in', 'sign_out', 'password_set',
        'join_proof_created', 'join_proof_withdrawn', 'server_identity_created', 'machine_joined',
        'agent_revoked', 'machine_removed', 'identity_conflict'));
