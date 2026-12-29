-- The end of a Machine and the end of an identity. No row goes away, and nothing sets one of the two back.
ALTER TABLE machines.machines
    -- When somebody removed the Machine. It is in no list then, and each of its identities has an end too.
    ADD COLUMN removed_at timestamptz;

ALTER TABLE machines.identities
    -- When somebody revoked it. On the identity and not on the Machine, because a Machine can get a new one later.
    ADD COLUMN revoked_at timestamptz;
