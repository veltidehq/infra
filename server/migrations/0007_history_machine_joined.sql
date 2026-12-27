-- The words of the History for a join, and the Machine of an entry, which nobody can add to an old entry later.
ALTER TABLE history.entries
    DROP CONSTRAINT entries_action_check,
    DROP CONSTRAINT entries_person_check,
    ADD CONSTRAINT entries_action_check CHECK (action IN ('sign_in', 'sign_out', 'password_set',
        'join_proof_created', 'join_proof_withdrawn', 'server_identity_created', 'machine_joined')),
    ADD CONSTRAINT entries_person_check
        CHECK (person IN ('local_account', 'host_command', 'not_signed_in', 'infra', 'agent')),
    ADD COLUMN machine_id uuid REFERENCES machines.machines (id),
    ADD CONSTRAINT entries_refusal_has_no_machine CHECK (result = 'done' OR machine_id IS NULL);
