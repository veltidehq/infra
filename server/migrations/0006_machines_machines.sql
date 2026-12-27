-- Each join makes a Machine and its identity. No name, address or key ever finds an existing one.
CREATE TABLE machines.machines (
    id uuid PRIMARY KEY,
    -- The host name that the Agent sent. Several Machines can have the same one.
    name text NOT NULL CHECK (name ~ '^[A-Za-z0-9._-]{1,64}$'),
    joined_at timestamptz NOT NULL DEFAULT now(),
    -- Says which Machines a proof made that somebody lost.
    join_proof_id uuid NOT NULL REFERENCES machines.join_proofs (id)
);

CREATE INDEX machines_order ON machines.machines (joined_at, id);
CREATE INDEX machines_join_proof ON machines.machines (join_proof_id);

CREATE TABLE machines.identities (
    -- The certificate of the Agent names this ID and the generation.
    id uuid PRIMARY KEY,
    machine_id uuid NOT NULL REFERENCES machines.machines (id),
    generation integer NOT NULL DEFAULT 1 CHECK (generation >= 1),
    -- SubjectPublicKeyInfo in DER: a point on the curve P-384 that is not compressed.
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 120),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX identities_machine ON machines.identities (machine_id);
