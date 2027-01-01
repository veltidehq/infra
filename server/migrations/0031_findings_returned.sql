-- Why an accepted Finding is in the Main List again, and the longest time for an acceptance.
ALTER TABLE findings.accepted_findings
    -- The acceptance ended before its end date, and the Finding did not. The row stays, because it says why the Finding is back.
    ADD COLUMN returned_at timestamptz,
    ADD COLUMN returned_by text CHECK (returned_by IN ('exploited', 'severity', 'person', 'record_continued')),
    ADD CONSTRAINT accepted_findings_return_is_whole CHECK (num_nonnulls(returned_at, returned_by) IN (0, 2));

-- Before this version, a row stayed after its end date, also when its Finding ended or somebody accepted it again.
UPDATE findings.accepted_findings AS one SET ended_at = now()
FROM findings.acceptances AS acceptance
WHERE acceptance.id = one.acceptance_id AND one.ended_at IS NULL AND (
    EXISTS (SELECT FROM findings.accepted_findings AS other JOIN findings.acceptances AS newer ON newer.id = other.acceptance_id
        WHERE other.ended_at IS NULL AND other.machine_id = one.machine_id AND other.source_package = one.source_package
            AND newer.vulnerability_id = acceptance.vulnerability_id AND newer.id > acceptance.id)
    OR NOT EXISTS (SELECT FROM findings.findings AS finding JOIN findings.lists AS list ON list.id = finding.list_id
        WHERE finding.machine_id = one.machine_id AND finding.source_package = one.source_package
            AND finding.state IN ('open', 'restart_needed') AND finding.since <= acceptance.accepted_at
            AND list.findings @> jsonb_build_array(jsonb_build_object('id', acceptance.vulnerability_id))));

CREATE OR REPLACE VIEW findings.accepted_now AS
    SELECT one.acceptance_id, one.machine_id, one.source_package,
        acceptance.vulnerability_id, acceptance.person, acceptance.reason, acceptance.until
    FROM findings.accepted_findings AS one JOIN findings.acceptances AS acceptance ON acceptance.id = one.acceptance_id
    WHERE one.ended_at IS NULL AND one.returned_at IS NULL AND acceptance.until > (now() AT TIME ZONE 'UTC')::date;

-- Each other row whose Finding did not end, so no Finding is accepted and back at the same time.
CREATE VIEW findings.returned_now AS
    SELECT one.acceptance_id, one.machine_id, one.source_package, acceptance.vulnerability_id,
        coalesce((one.returned_at AT TIME ZONE 'UTC')::date, acceptance.until) AS since,
        coalesce(one.returned_by, 'time') AS cause
    FROM findings.accepted_findings AS one JOIN findings.acceptances AS acceptance ON acceptance.id = one.acceptance_id
    WHERE one.ended_at IS NULL
        AND (one.returned_at IS NOT NULL OR acceptance.until <= (now() AT TIME ZONE 'UTC')::date);

-- For the whole install. It applies to new acceptances only.
CREATE TABLE findings.longest_acceptance (months smallint NOT NULL CHECK (months BETWEEN 1 AND 24));

-- Each row has the same key, so there is at most one.
CREATE UNIQUE INDEX longest_acceptance_at_most_one ON findings.longest_acceptance ((true));

INSERT INTO findings.longest_acceptance (months) VALUES (12);
