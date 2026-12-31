-- The session of a report and its number there. They say which one of two reports is the newer one, and no clock does.
ALTER TABLE inventory.inventories
    -- Both are NULL for a report from before this version, and each new one takes its place.
    ADD COLUMN session_id uuid,
    ADD COLUMN request_number bigint;
