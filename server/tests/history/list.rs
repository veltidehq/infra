//! The list of the History: pages of 25 with the newest entry first, and each cursor that Infra refuses.

use serde_json::Value;
use uuid::Uuid;

use crate::running_infra::Infra;
use crate::{TestResult, refusal, refused, secrets, signed_in_browser};

const LIST: &str = "/api/v1/history-entries";
const PAGE: usize = 25;

// 47 older entries, so that the second page is full and the last one. Three in a row have the same time.
// NOTE: one statement, because `now()` of a second one can be in the next second, and then no times are equal.
const OLDER: &str = "
    INSERT INTO history.entries (id, occurred_at, action, person, result, refusal, is_limit_reached)
    SELECT gen_random_uuid(),
        date_trunc('second', now()) - interval '1 hour' - interval '1 minute' * (number / 3),
        kind.action, kind.person, kind.result, kind.refusal, number % 10 = 9
    FROM generate_series(0, 46) AS number
    JOIN (VALUES (0, 'sign_in', 'local_account', 'done', NULL),
            (1, 'sign_out', 'not_signed_in', 'refused', 'wrong_origin'))
        AS kind (remainder, action, person, result, refusal) ON kind.remainder = number % 2";

/// NOTE: through the index, the rows come in the order of their IDs also when the question asks only for the time.
const WITHOUT_INDEX: &str = "DROP INDEX history.entries_order";

/// A fixed time, so the answer shows the exact text of the API, with its microseconds and `Z`.
const OLD_ENTRY: &str = "
    INSERT INTO history.entries (id, occurred_at, action, person, result)
    VALUES (gen_random_uuid(), '2026-01-01 12:30:05.000123+13', 'sign_out', 'local_account', 'done')";

/// Each entry as the API shows it, the newest first. With the same time, the larger ID is first.
const EXPECTED: &str = "
    SELECT jsonb_build_object('id', id, 'action', action, 'person', person, 'result', result,
        'refusal', refusal, 'is_limit_reached', is_limit_reached, 'accepted_risk', NULL, 'longest_months', NULL, 'occurred_at',
        to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))::text
    FROM history.entries ORDER BY occurred_at DESC, id DESC";

async fn expected(infra: &Infra) -> TestResult<Vec<Value>> {
    let entries: Vec<String> = sqlx::query_scalar(EXPECTED)
        .fetch_all(&infra.database.pool)
        .await?;
    let entries = entries.iter().map(|entry| serde_json::from_str(entry));
    Ok(entries.collect::<Result<_, _>>()?)
}

#[tokio::test]
async fn container_the_list_has_pages_of_25() -> TestResult {
    let infra = Infra::start("list").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    infra.database.change(OLDER).await?;
    let pool = &infra.database.pool;
    sqlx::raw_sql(WITHOUT_INDEX).execute(pool).await?;
    let expected = expected(&infra).await?;
    assert_eq!(
        expected.len(),
        2 * PAGE,
        "47, the identity, the password and the sign-in"
    );
    let same_time = |one: usize| expected[one]["occurred_at"] == expected[one + 1]["occurred_at"];
    assert!(
        same_time(PAGE - 1),
        "the first page ends between equal times"
    );

    let first = browser.get(LIST).await?;
    assert_eq!(first.status, 200, "{first:?}");
    assert_eq!(first.header("cache-control"), Some("no-store"));
    let first = first.json()?;
    assert_eq!(first.as_object().map(|page| page.len()), Some(2), "{first}");
    assert_eq!(first["history_entries"], Value::from(&expected[..PAGE]));
    let cursor = first["next_cursor"].as_str().ok_or("no cursor")?;
    assert_eq!(expected[PAGE - 1]["id"], cursor, "the ID of the last entry");

    // An entry that comes between two pages moves nothing.
    let other = signed_in_browser(&infra, &password).await?;
    let second = browser.get(&format!("{LIST}?cursor={cursor}")).await?;
    assert_eq!(second.status, 200, "{second:?}");
    let second = second.json()?;
    assert_eq!(second["history_entries"], Value::from(&expected[PAGE..]));
    assert_eq!(second["next_cursor"], Value::Null, "no page follows");

    let again = browser.get(LIST).await?.json()?;
    let newest = &again["history_entries"];
    assert_eq!(newest[0]["action"], "sign_in", "the newest entry is first");
    assert_eq!(newest[1], expected[0]);
    assert_eq!(newest.as_array().map(Vec::len), Some(PAGE));

    let secrets = secrets(&[&password], &[&browser, &other]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_bad_cursor_is_refused() -> TestResult {
    let infra = Infra::start("cursor").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    infra.database.change(OLD_ENTRY).await?;
    let known = "SELECT id::text FROM history.entries ORDER BY occurred_at DESC LIMIT 1";
    let known = infra.database.text(known).await?;
    let good = browser.get(&format!("{LIST}?cursor={known}")).await?;
    assert_eq!(good.status, 200, "{good:?}");
    let good = good.json()?;
    let older = good["history_entries"].as_array().ok_or("no entries")?;
    assert_eq!(
        older.len(),
        3,
        "the password, the identity and the old entry"
    );
    assert_eq!(older[2]["occurred_at"], "2025-12-31T23:30:05.000123Z");

    let unknown = Uuid::now_v7();
    for (name, query) in [
        ("an empty cursor", "cursor=".to_owned()),
        ("two cursors", format!("cursor={known}&cursor={known}")),
        ("no ID", "cursor=not-an-id".to_owned()),
        ("an ID and more", format!("cursor={known}0")),
        ("SQL", "cursor=%27%20OR%20%271%27%3D%271".to_owned()),
        ("the ID of no entry", format!("cursor={unknown}")),
        ("another parameter", "limit=5".to_owned()),
        (
            "a cursor and another parameter",
            format!("cursor={known}&page=2"),
        ),
    ] {
        let answer = browser.get(&format!("{LIST}?{query}")).await?;
        assert_eq!(refusal(&answer), refused(400, "invalid_request"), "{name}");
    }

    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
