-- The words of the History for joining, and `infra`, which is the Server itself.
ALTER TABLE history.entries
    DROP CONSTRAINT entries_action_check,
    DROP CONSTRAINT entries_person_check,
    ADD CONSTRAINT entries_action_check CHECK (action IN ('sign_in', 'sign_out', 'password_set',
        'join_proof_created', 'join_proof_withdrawn', 'server_identity_created')),
    ADD CONSTRAINT entries_person_check
        CHECK (person IN ('local_account', 'host_command', 'not_signed_in', 'infra'));
