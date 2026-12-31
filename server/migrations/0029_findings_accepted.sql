-- The risks that somebody accepted: one row for each decision, and one for each Finding that it covers.
CREATE TABLE findings.acceptances (
    id uuid PRIMARY KEY,
    vulnerability_id text NOT NULL,
    -- A word of the History. Only a person who signed in can accept a risk.
    person text NOT NULL CHECK (person = 'local_account'),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 1000),
    -- A day in UTC. From its first moment on, the Findings are in the Main List again.
    until date NOT NULL,
    accepted_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX acceptances_by_vulnerability ON findings.acceptances (vulnerability_id);

CREATE TABLE findings.accepted_findings (
    acceptance_id uuid NOT NULL REFERENCES findings.acceptances (id),
    machine_id uuid NOT NULL REFERENCES machines.machines (id),
    -- With the source package, because another package with the same vulnerability is a new problem.
    source_package text NOT NULL,
    -- NULL while the Finding did not end.
    ended_at timestamptz,
    PRIMARY KEY (acceptance_id, machine_id, source_package)
);

CREATE INDEX accepted_findings_by_machine ON findings.accepted_findings (machine_id) WHERE ended_at IS NULL;

-- The one condition for an acceptance that counts. NOTE: all reads use it, so that no two numbers disagree.
CREATE VIEW findings.accepted_now AS
    SELECT one.acceptance_id, one.machine_id, one.source_package,
        acceptance.vulnerability_id, acceptance.person, acceptance.reason, acceptance.until
    FROM findings.accepted_findings AS one JOIN findings.acceptances AS acceptance ON acceptance.id = one.acceptance_id
    WHERE one.ended_at IS NULL AND acceptance.until > (now() AT TIME ZONE 'UTC')::date;
