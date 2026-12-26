//! The list of the Machines, as the page asks for it.

use serde_json::{Value, json};

use super::{MACHINES, join};
use crate::joining::new_proof;
use crate::running_infra::Infra;
use crate::{TestResult, refusal, refused, secrets, signed_in_browser};

/// The first Machine of the test joined last, so that neither the ID nor the name gives the order.
const LAST: &str = "UPDATE machines.machines SET joined_at = joined_at + interval '1 day'
    WHERE name = 'web-02'";
const LISTED: &str = "SELECT jsonb_agg(jsonb_build_object('id', id, 'name', name, 'joined_at',
        to_char(joined_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))
        ORDER BY joined_at)::text FROM machines.machines";
const JOINED_AFTER: &str =
    "SELECT (extract(epoch FROM now() - min(joined_at)) * 1000000)::bigint FROM machines.machines";
const HUNDRED_MORE: &str = "INSERT INTO machines.machines (id, name, joined_at, join_proof_id)
    SELECT gen_random_uuid(), 'web-more', now(), (SELECT id FROM machines.join_proofs)
    FROM generate_series(1, 100)";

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
    // The longest name is there too, and two Machines have the same name.
    let longest = "a".repeat(64);
    for name in ["web-02", "db-01", &longest, "db-01"] {
        join(&infra, &proof.token, name).await?;
    }
    let age = infra.database.number(JOINED_AFTER).await?;
    assert!((0..60_000_000).contains(&age), "joined {age} µs ago");
    infra.database.change(LAST).await?;
    let answer = browser.get(MACHINES).await?;
    let expected: Value = serde_json::from_str(&infra.database.text(LISTED).await?)?;
    assert_eq!(answer.json()?, json!({ "machines": expected }));
    let names: Vec<_> = expected.as_array().into_iter().flatten().collect();
    let names: Vec<_> = names.iter().map(|one| &one["name"]).collect();
    assert_eq!(names, ["db-01", &longest, "db-01", "web-02"]);

    // Without pages: version 1 is for 1,000 Machines.
    infra.database.change(HUNDRED_MORE).await?;
    let listed = browser.get(MACHINES).await?.json()?;
    assert_eq!(listed["machines"].as_array().map(Vec::len), Some(104));

    let stranger = infra.browser().get(MACHINES).await?;
    assert_eq!(refusal(&stranger), refused(401, "signed_out"));
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
