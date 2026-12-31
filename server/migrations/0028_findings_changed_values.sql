-- A change also has the old and the new value of a fix, a severity and the exploited mark, when they are other ones. Else both are NULL.
ALTER TABLE findings.changes
    ADD COLUMN old_fix text,
    ADD COLUMN new_fix text,
    ADD COLUMN old_severity text,
    ADD COLUMN new_severity text,
    ADD COLUMN old_is_exploited boolean,
    ADD COLUMN new_is_exploited boolean,
    -- Without "installed", because then the state is "restart_needed".
    ADD CONSTRAINT changes_old_fix_check CHECK (old_fix IN ('available', 'held', 'not_in_sources', 'not_released', 'refused')),
    ADD CONSTRAINT changes_new_fix_check CHECK (new_fix IN ('available', 'held', 'not_in_sources', 'not_released', 'refused')),
    ADD CONSTRAINT changes_old_severity_check
        CHECK (old_severity IN ('critical', 'high', 'medium', 'low', 'negligible', 'unknown')),
    ADD CONSTRAINT changes_new_severity_check
        CHECK (new_severity IN ('critical', 'high', 'medium', 'low', 'negligible', 'unknown')),
    ADD CONSTRAINT changes_have_both_values CHECK ((old_fix IS NULL) = (new_fix IS NULL)
        AND (old_severity IS NULL) = (new_severity IS NULL) AND (old_is_exploited IS NULL) = (new_is_exploited IS NULL)),
    ADD CONSTRAINT changes_have_other_values
        CHECK (old_fix <> new_fix AND old_severity <> new_severity AND old_is_exploited <> new_is_exploited),
    -- An ended Finding has only the last values from before its end. NOTE: a check permits NULL, so it needs the `coalesce`.
    ADD CONSTRAINT changes_have_values_of_now CHECK (num_nonnulls(old_fix, old_severity, old_is_exploited) = 0
        OR coalesce(old_state IN ('open', 'restart_needed') AND new_state IN ('open', 'restart_needed'), false)),
    ADD CONSTRAINT changes_have_open_fixes CHECK (old_fix IS NULL OR (old_state = 'open' AND new_state = 'open')),
    -- Before, a change always had two states.
    DROP CONSTRAINT changes_have_two_states,
    ADD CONSTRAINT changes_have_news CHECK (old_state IS DISTINCT FROM new_state
        OR num_nonnulls(old_fix, old_severity, old_is_exploited) > 0);
