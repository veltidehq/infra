-- The system of a Machine at its last evaluation, so that the page Findings can filter by it and name the vendor.
-- NOTE: both are NULL until the next evaluation, and also for a system that Infra does not support. Each start evaluates all Machines.
ALTER TABLE findings.evaluations
    ADD COLUMN system text,
    ADD COLUMN release text,
    ADD CONSTRAINT evaluations_have_whole_systems CHECK ((system IS NULL) = (release IS NULL));
