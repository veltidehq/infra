//! The list of the Machines, as the page asks for it, and the rows that the table of the Machines refuses.

use serde_json::{Value, json};

use super::{MACHINES, join};
use crate::joining::new_proof;
use crate::running_infra::{Database, Infra};
use crate::{TestResult, refusal, refused, secrets, signed_in_browser};

/// The first Machine of the test joined at the same time as the last one, so that only the ID gives their order.
/// The update also puts its row behind the others, so the order of the rows in the table is another one.
const TOGETHER: &str = "UPDATE machines.machines
    SET joined_at = (SELECT max(joined_at) FROM machines.machines) WHERE name = 'Web_02'";
/// The index has the right order, and would hide a question without it.
const WITHOUT_INDEX: &str = "DROP INDEX machines.machines_order";
/// None of them reported yet.
const LISTED: &str = "SELECT jsonb_agg(jsonb_build_object('id', id, 'name', name, 'joined_at',
        to_char(joined_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        'last_reported_at', NULL, 'seconds_since_report', NULL, 'is_reporting', true, 'revoked_at', NULL,
        'conflict_since', NULL, 'possible_replacement_of', NULL,
        'assessment', jsonb_build_object('state', 'waiting', 'is_release_ended', false, 'finding_count', NULL,
            'update_count', NULL, 'not_assessed', '[]'::jsonb, 'system', NULL, 'release', NULL, 'restart', NULL))
        ORDER BY joined_at, id)::text FROM machines.machines";
const JOINED_AFTER: &str =
    "SELECT (extract(epoch FROM now() - min(joined_at)) * 1000000)::bigint FROM machines.machines";
/// With one time for all, and with IDs in no order.
const THOUSAND_MORE: &str = "INSERT INTO machines.machines (id, name, joined_at, join_proof_id)
    SELECT gen_random_uuid(), 'web-more', now(), (SELECT id FROM machines.join_proofs)
    FROM generate_series(1, 1000)";

#[tokio::test]
async fn container_the_list_has_each_machine_in_the_order_of_the_joins() -> TestResult {
    let infra = Infra::start("machines").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let empty = browser.get(MACHINES).await?;
    assert_eq!(empty.status, 200, "{empty:?}");
    assert_eq!(empty.json()?, json!({"machines": []}));
    assert_eq!(empty.header("cache-control"), Some("no-store"));

    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    // The longest name is there too, one has a capital letter and each kind of sign, and two Machines have the same name.
    let longest = "a".repeat(64);
    for name in ["Web_02", "db-01", &longest, "db-01"] {
        join(&infra, &proof.token, name).await?;
    }
    let age = infra.database.number(JOINED_AFTER).await?;
    assert!((0..60_000_000).contains(&age), "joined {age} µs ago");
    infra.database.change(TOGETHER).await?;
    sqlx::query(WITHOUT_INDEX)
        .execute(&infra.database.pool)
        .await?;
    let answer = browser.get(MACHINES).await?;
    let expected: Value = serde_json::from_str(&infra.database.text(LISTED).await?)?;
    assert_eq!(answer.json()?, json!({ "machines": expected }));
    let names: Vec<_> = expected.as_array().into_iter().flatten().collect();
    let names: Vec<_> = names.iter().map(|one| &one["name"]).collect();
    assert_eq!(names, ["db-01", &longest, "Web_02", "db-01"]);

    // Without pages: version 1 is for 1,000 Machines.
    infra.database.change(THOUSAND_MORE).await?;
    let listed = browser.get(MACHINES).await?.json()?;
    assert_eq!(listed["machines"].as_array().map(Vec::len), Some(1004));
    let expected: Value = serde_json::from_str(&infra.database.text(LISTED).await?)?;
    assert!(listed["machines"] == expected, "another order");

    let stranger = infra.browser().get(MACHINES).await?;
    assert_eq!(refusal(&stranger), refused(401, "signed_out"));
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

const PLANTED_PROOF: &str = "INSERT INTO machines.join_proofs (id, secret_hash, expires_at)
    VALUES (gen_random_uuid(), decode(repeat('00', 32), 'hex'), now() + interval '1 day')";
const PLANTED_MACHINE: &str = "INSERT INTO machines.machines (id, name, join_proof_id)
    SELECT gen_random_uuid(), $1, id FROM machines.join_proofs";
/// `$1` is the length of the public key, and `$2` the generation.
const PLANTED_IDENTITY: &str = "INSERT INTO machines.identities (id, machine_id, joined_as, generation, public_key)
    SELECT gen_random_uuid(), id, id, $2, decode(repeat('00', $1), 'hex') FROM machines.machines LIMIT 1";
const ASKS_ABOUT_ITSELF: &str = "UPDATE machines.machines SET possible_replacement_of = id";
const ASKS_ABOUT_NOBODY: &str =
    "UPDATE machines.machines SET possible_replacement_of = gen_random_uuid()";

/// The last version without the hardware ID.
const VERSION_BEFORE: i64 = 13;
const PLANTED_BEFORE: &str = "INSERT INTO machines.identities (id, machine_id, public_key)
    SELECT gen_random_uuid(), id, decode(repeat('00', 120), 'hex') FROM machines.machines";
/// Each Agent that joined before still names its own Machine, and nobody knows its hardware.
const IS_AS_BEFORE: &str = "SELECT count(*) FROM machines.machines AS one
    JOIN machines.identities AS two ON two.machine_id = one.id AND two.joined_as = one.id
    WHERE one.hardware_id IS NULL AND one.possible_replacement_of IS NULL";

#[tokio::test]
async fn container_an_upgrade_keeps_each_machine_with_its_agent() -> TestResult {
    let database = Database::create("upgrade_hardware").await?;
    let migrations = sqlx::migrate!();
    migrations.run_to(VERSION_BEFORE, &database.pool).await?;
    database.change(PLANTED_PROOF).await?;
    for name in ["web-01", "web-02"] {
        let planted = sqlx::query(PLANTED_MACHINE).bind(name);
        planted.execute(&database.pool).await?;
    }
    database.change(PLANTED_BEFORE).await?;
    migrations.run(&database.pool).await?;
    assert_eq!(database.number(IS_AS_BEFORE).await?, 2);
    database.remove().await
}

#[tokio::test]
async fn container_the_database_refuses_a_row_that_is_no_machine() -> TestResult {
    let database = Database::create("no_machine").await?;
    let pool = &database.pool;
    sqlx::migrate!().run(pool).await?;
    database.change(PLANTED_PROOF).await?;
    let state = |done: Result<_, sqlx::Error>| match done {
        Err(sqlx::Error::Database(refusal)) => refusal.code().map(String::from),
        Err(error) => Some(error.to_string()),
        Ok(_) => None,
    };
    let check_violation = Some("23514".to_owned());
    let (longest, too_long) = ("a".repeat(64), "a".repeat(65));
    for name in ["", "web 01", "web/01", "web-01\n", "w\u{e9}b", &too_long] {
        let planted = sqlx::query(PLANTED_MACHINE).bind(name).execute(pool).await;
        assert_eq!(state(planted), check_violation, "the name {name:?}");
    }
    let planted = sqlx::query(PLANTED_MACHINE).bind(&longest);
    assert_eq!(state(planted.execute(pool).await), None);
    // A point on the curve P-384 that is not compressed has 120 bytes with its algorithm.
    for (length, generation, expected) in [
        (119, 1, &check_violation),
        (121, 1, &check_violation),
        (120, 0, &check_violation),
        (120, 1, &None),
    ] {
        let planted = sqlx::query(PLANTED_IDENTITY).bind(length).bind(generation);
        let planted = state(planted.execute(pool).await);
        assert_eq!(planted, *expected, "{length} bytes, number {generation}");
    }
    let foreign_key_violation = Some("23503".to_owned());
    for (question, expected) in [
        (ASKS_ABOUT_ITSELF, check_violation),
        (ASKS_ABOUT_NOBODY, foreign_key_violation),
    ] {
        let planted = sqlx::query(question).execute(pool).await;
        assert_eq!(state(planted), expected, "{question}");
    }
    database.remove().await
}
