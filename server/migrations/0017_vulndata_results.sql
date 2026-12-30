-- What Grype found for each distinct package. Many Machines share a row, and many packages of one source share a set.
-- Measured with 1,000 Machines: one row for each vulnerability needs 40 times the space of these three tables.
CREATE TABLE vulndata.packages (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- SHA-256 of all other columns, because together they are too long for an index.
    key bytea NOT NULL UNIQUE CHECK (length(key) = 32),
    -- The release of the data, for example `ubuntu 24.04+esm`.
    release text NOT NULL,
    name text NOT NULL,
    version text NOT NULL,
    architecture text NOT NULL,
    source text NOT NULL,
    source_version text NOT NULL,
    module_stream text
);

-- A list of vulnerabilities that never changes, so a later version of the data finds it again.
CREATE TABLE vulndata.vulnerability_sets (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    digest bytea NOT NULL UNIQUE CHECK (length(digest) = 32),
    vulnerabilities jsonb NOT NULL
);

-- One result for each package and version of the data. Nothing changes it later.
CREATE TABLE vulndata.results (
    package_id bigint NOT NULL REFERENCES vulndata.packages (id),
    data_version_id uuid NOT NULL REFERENCES vulndata.data_versions (id),
    state text NOT NULL CHECK (state IN ('assessed', 'no_data', 'match_failed')),
    vulnerability_set_id bigint REFERENCES vulndata.vulnerability_sets (id),
    PRIMARY KEY (package_id, data_version_id),
    -- A package without an answer never looks like one without vulnerabilities.
    CHECK ((state = 'assessed') = (vulnerability_set_id IS NOT NULL))
);

CREATE INDEX results_by_vulnerability_set ON vulndata.results (vulnerability_set_id);
