-- The account that `infra-server set-password` makes. Without a row, nobody can sign in.
CREATE TABLE access.local_accounts (
    id uuid PRIMARY KEY,
    password_salt bytea NOT NULL CHECK (octet_length(password_salt) >= 16),
    password_hash bytea NOT NULL CHECK (octet_length(password_hash) = 32),
    password_set_at timestamptz NOT NULL DEFAULT now(),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    blocked_until timestamptz
);

-- Each row has the same key, so there is at most one.
CREATE UNIQUE INDEX local_accounts_at_most_one ON access.local_accounts ((true));

-- Only the browser has the secret of a session; `token_hash` is its SHA-256.
CREATE TABLE access.sessions (
    id uuid PRIMARY KEY,
    local_account_id uuid NOT NULL REFERENCES access.local_accounts (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    signed_in_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
