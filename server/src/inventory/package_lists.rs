//! When the package lists of a Machine were published, and why its offered updates are not known, for the page of its updates.

use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::{ANSWER_LIMIT, Error, in_time};

// The updates have the reason of the packages too, when the Agent could read neither. NOTE: the time is a number of the
// Machine, and a large one is no time of PostgreSQL. No list is newer than its report.
const LISTS: &str = "SELECT missing, are_old,
        to_char(lists_from AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS lists_from
    FROM inventory.inventories
    CROSS JOIN LATERAL (SELECT (facts ->> 'package_lists_published_at')::numeric AS seconds) AS sent
    CROSS JOIN LATERAL (SELECT
        CASE WHEN seconds < extract(epoch FROM reported_at) THEN to_timestamp(seconds::float8)
            WHEN seconds IS NOT NULL THEN reported_at END AS lists_from,
        CASE 'unknown' WHEN facts #>> '{updates,state}' THEN facts #>> '{updates,value}'
            WHEN facts #>> '{packages,state}' THEN facts #>> '{packages,value}' END AS missing) AS of_facts
    CROSS JOIN LATERAL (SELECT coalesce(now() - lists_from > interval '7 days', false) AS are_old) AS age
    WHERE machine_id = $1";

#[derive(Default, FromRow)]
pub struct PackageLists {
    /// The reason in the words of the report. `None` when the updates are known.
    pub missing: Option<String>,
    /// `None` for `dnf` and for an older Agent.
    pub lists_from: Option<String>,
    /// More than 7 days, so newer versions are possibly missing.
    pub are_old: bool,
}

/// Empty for a Machine without a report.
pub async fn package_lists(pool: &PgPool, machine: Uuid) -> Result<PackageLists, Error> {
    let lists = sqlx::query_as(LISTS).bind(machine).fetch_optional(pool);
    let lists: Option<PackageLists> = in_time(ANSWER_LIMIT, lists).await?;
    Ok(lists.unwrap_or_default())
}
