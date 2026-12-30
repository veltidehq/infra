-- The releases to which their vendor gives no more security updates, for each version of the data.
CREATE TABLE vulndata.ended_releases (
    -- As in `vulndata.packages`, for example `debian 11`.
    release text NOT NULL,
    data_version_id uuid NOT NULL REFERENCES vulndata.data_versions (id),
    PRIMARY KEY (data_version_id, release)
);

-- The older results do not have this, and they are wrong for the metapackages of a kernel. Each start matches what has no result.
DELETE FROM vulndata.results;
