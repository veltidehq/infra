-- `history` holds who changed what. Nobody can change or delete an entry.
CREATE SCHEMA history;

CREATE TABLE history.entries (
    id uuid PRIMARY KEY,
    -- The time after each wait for a lock. `now()` is the start of the transaction, which can be before an earlier change.
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    action text NOT NULL CHECK (action IN ('sign_in', 'sign_out', 'password_set')),
    person text NOT NULL CHECK (person IN ('local_account', 'host_command', 'not_signed_in')),
    result text NOT NULL CHECK (result IN ('done', 'refused')),
    -- The code of the refusal, never a text of the request.
    refusal text,
    -- More refusals with this code can follow without an entry.
    is_limit_reached boolean NOT NULL DEFAULT false,
    CONSTRAINT entries_refusal_has_a_code CHECK ((result = 'refused') = (refusal IS NOT NULL)),
    CONSTRAINT entries_limit_is_for_refusals CHECK (result = 'refused' OR NOT is_limit_reached)
);

CREATE INDEX entries_order ON history.entries (occurred_at, id);

CREATE FUNCTION history.refuse_change_of_entries() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'an entry of the History cannot be changed or deleted' USING ERRCODE = 'insufficient_privilege';
END
$$;

-- NOTE: a trigger, because REVOKE has no effect on a superuser. ALWAYS, because `session_replication_role` switches others off.
CREATE TRIGGER entries_stay BEFORE UPDATE OR DELETE OR TRUNCATE ON history.entries
    FOR EACH STATEMENT EXECUTE FUNCTION history.refuse_change_of_entries();
ALTER TABLE history.entries ENABLE ALWAYS TRIGGER entries_stay;
