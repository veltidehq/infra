-- `machines` holds the identity of the Server and the proofs with which an Agent can join.
CREATE SCHEMA machines;

CREATE TABLE machines.certificate_authorities (
    id uuid PRIMARY KEY,
    -- X.509 in DER.
    certificate bytea NOT NULL,
    -- The nonce, the encrypted private key and the tag. The encryption binds `id` and `certificate` to it.
    sealed_key bytea NOT NULL CHECK (octet_length(sealed_key) > 12 + 16)
);

-- Each row has the same key, so there is at most one. A second authority would be another Server for each Agent.
CREATE UNIQUE INDEX certificate_authorities_at_most_one ON machines.certificate_authorities ((true));

-- Only the person who made a proof has its secret; `secret_hash` is its SHA-256. A row stays after the end of the proof.
CREATE TABLE machines.join_proofs (
    id uuid PRIMARY KEY,
    secret_hash bytea NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    withdrawn_at timestamptz,
    machine_count integer NOT NULL DEFAULT 0 CHECK (machine_count >= 0)
);
