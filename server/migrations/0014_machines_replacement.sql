-- A Machine that somebody installed again: the hardware that both joins name, the question, and the join of each identity.
ALTER TABLE machines.machines
    -- The UUID in the firmware, as the Agent sent it with its join. It proves nothing. NULL for a Machine without one.
    ADD COLUMN hardware_id uuid,
    -- The older Machine about which Infra asks. The answer No sets it to NULL, and nothing sets it again.
    ADD COLUMN possible_replacement_of uuid REFERENCES machines.machines (id),
    ADD CONSTRAINT machines_replace_no_other_than_themselves CHECK (possible_replacement_of <> id);

ALTER TABLE machines.identities
    -- The Machine that the join made. The Agent names it in each report, also after `machine_id` became an older Machine.
    ADD COLUMN joined_as uuid REFERENCES machines.machines (id);
UPDATE machines.identities SET joined_as = machine_id;
ALTER TABLE machines.identities ALTER COLUMN joined_as SET NOT NULL;
