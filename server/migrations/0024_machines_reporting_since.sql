-- Since when a Machine reports without a gap, and how much of a time the Server was there. A Fixed Finding waits with both.
ALTER TABLE machines.machines
    -- The first report after a time in which the Machine was "Not reporting", or of a new installation.
    ADD COLUMN reporting_since timestamptz;
-- Nobody knows the reports before the last one.
UPDATE machines.machines SET reporting_since = last_reported_at;

-- The time between the two without the absences of the Server. The last one can be without a row yet: `presence.rs` records it some
-- seconds after the database is back, and has the same 90 seconds.
-- NOTE: a clock that somebody corrected can give an end before the begin, and then the time is negative.
CREATE FUNCTION machines.time_with_server(began timestamptz, ended timestamptz) RETURNS interval LANGUAGE sql STABLE AS $$
    SELECT ended - began - coalesce(sum(least(absence.ended_at, ended) - greatest(absence.began_at, began)), interval '0')
    FROM (SELECT began_at, ended_at FROM machines.server_absences
        UNION ALL
        SELECT seen_at, now() FROM machines.server_presence WHERE seen_at < now() - interval '90 seconds') AS absence
    WHERE absence.ended_at > began AND absence.began_at < ended AND began < ended
$$;
