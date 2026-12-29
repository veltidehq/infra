-- When each Machine last reported, and when the Server ran. A time without the Server is no missed report.
ALTER TABLE machines.machines
    -- When the last good report arrived. Only the module `inventory` gives it, together with the report.
    ADD COLUMN last_reported_at timestamptz;

-- The last sign of the Server, which it renews every 30 s.
CREATE TABLE machines.server_presence (seen_at timestamptz NOT NULL);

-- Each row has the same key, so there is at most one.
CREATE UNIQUE INDEX server_presence_at_most_one ON machines.server_presence ((true));

-- Each time in which the Server did not run or could not use its database.
CREATE TABLE machines.server_absences (
    began_at timestamptz PRIMARY KEY,
    ended_at timestamptz NOT NULL,
    CONSTRAINT server_absences_end_after_their_begin CHECK (ended_at > began_at)
);

-- Nobody recorded the reports before this version, so no Machine is "Not reporting" because of the upgrade. The sign is here
-- too, because a first start that fails after this leaves a time that must not count.
INSERT INTO machines.server_presence (seen_at) VALUES (now());
INSERT INTO machines.server_absences (began_at, ended_at)
    SELECT min(joined_at), now() FROM machines.machines HAVING min(joined_at) < now();
