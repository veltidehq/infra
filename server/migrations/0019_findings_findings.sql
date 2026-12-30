-- The Findings of each Machine, each change of them, and what the last evaluation of a Machine says.
CREATE SCHEMA findings;

-- A list that never changes, so many Machines with the same packages share it. The one of a kernel has thousands of entries.
CREATE TABLE findings.lists (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    digest bytea NOT NULL UNIQUE CHECK (length(digest) = 32),
    -- An entry has `places` only when not all packages of the row have its vulnerability.
    findings jsonb NOT NULL
);

-- One row for all Findings of a source package that Infra found first at the same time.
CREATE TABLE findings.findings (
    machine_id uuid NOT NULL REFERENCES machines.machines (id),
    source_package text NOT NULL,
    state text NOT NULL CHECK (state = 'open'),
    open_since timestamptz NOT NULL,
    -- The installed packages: name, version and architecture.
    packages jsonb NOT NULL,
    list_id bigint NOT NULL REFERENCES findings.lists (id),
    PRIMARY KEY (machine_id, source_package, state, open_since)
);

CREATE INDEX findings_by_list ON findings.findings (list_id);

-- One row for each group of Findings that came or went together.
CREATE TABLE findings.changes (
    id uuid PRIMARY KEY,
    machine_id uuid NOT NULL REFERENCES machines.machines (id),
    source_package text NOT NULL,
    -- NULL for Findings that are new.
    old_state text CHECK (old_state = 'open'),
    -- NULL for Findings that an answer does not have any more.
    new_state text CHECK (new_state = 'open'),
    cause text NOT NULL CHECK (cause IN ('outside_infra', 'new_data')),
    -- NULL when Infra had no data.
    data_version_id uuid REFERENCES vulndata.data_versions (id),
    changed_at timestamptz NOT NULL DEFAULT now(),
    list_id bigint NOT NULL REFERENCES findings.lists (id),
    CONSTRAINT changes_have_two_states CHECK (old_state IS DISTINCT FROM new_state)
);

CREATE INDEX changes_by_list ON findings.changes (list_id);

CREATE FUNCTION findings.refuse_change_of_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a change of a Finding cannot be changed or deleted' USING ERRCODE = 'insufficient_privilege';
END
$$;

-- NOTE: as for the entries of the History, a trigger and ALWAYS.
CREATE TRIGGER changes_stay BEFORE UPDATE OR DELETE OR TRUNCATE ON findings.changes
    FOR EACH STATEMENT EXECUTE FUNCTION findings.refuse_change_of_changes();
ALTER TABLE findings.changes ENABLE ALWAYS TRIGGER changes_stay;

-- The last evaluation of each Machine. Without a row, the Machine waits for its first one.
CREATE TABLE findings.evaluations (
    machine_id uuid PRIMARY KEY REFERENCES machines.machines (id),
    -- NULL when Infra had no data.
    data_version_id uuid REFERENCES vulndata.data_versions (id),
    state text NOT NULL CHECK (state IN ('assessed', 'no_data', 'no_packages')),
    is_release_ended boolean NOT NULL,
    finding_count integer NOT NULL CHECK (finding_count >= 0),
    -- Packages of the vendor without an answer.
    no_data_count integer NOT NULL CHECK (no_data_count >= 0),
    match_failed_count integer NOT NULL CHECK (match_failed_count >= 0),
    -- Each offered update with the list of the Findings that it closes. NULL when nobody knows the updates.
    updates jsonb,
    update_count integer CHECK (update_count >= 0),
    CONSTRAINT evaluations_count_known_updates CHECK ((updates IS NULL) = (update_count IS NULL))
);
