-- The Vulnerability Data. The files of the active version are in the folder INFRA_DATA_DIR, below its checksum.
CREATE SCHEMA vulndata;

-- Each version that was active one time. Later results name the ID, so a row stays when its files are gone.
CREATE TABLE vulndata.data_versions (
    id uuid PRIMARY KEY,
    -- SHA-256 of the file from the source, in small hexadecimal digits. It is also the name of the folder.
    checksum text NOT NULL UNIQUE CHECK (checksum ~ '^[0-9a-f]{64}$'),
    published_at timestamptz NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT now(),
    is_active boolean NOT NULL
);

CREATE UNIQUE INDEX data_versions_at_most_one_active ON vulndata.data_versions (is_active) WHERE is_active;

-- The end of the last check. There is no row before the first one ended.
CREATE TABLE vulndata.last_check (
    ended_at timestamptz NOT NULL,
    result text NOT NULL CHECK (result IN ('activated', 'current', 'wrong_checksum', 'incomplete', 'from_the_future',
        'older', 'unusable', 'no_space', 'unreachable', 'address_refused', 'failed'))
);

-- Each row has the same key, so there is at most one.
CREATE UNIQUE INDEX last_check_at_most_one ON vulndata.last_check ((true));
