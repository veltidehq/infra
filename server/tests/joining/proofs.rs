//! A new proof to join: what its answer has, what the database keeps, the limits of the end date, and an old sign-in.

use std::collections::BTreeSet;

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

use super::{
    CREATED, IDENTITY_CREATED, NewProof, PROOF_ROWS, PROOFS, THREE_MACHINES, WITHDRAWN, create,
    create_refusal, each_row, end_in, hexadecimal, list, new_proof, withdraw,
};
use crate::history::{PASSWORD_SET, SIGN_IN, entries};
use crate::running_infra::{Database, Infra};
use crate::{TestResult, refusal, refused, secrets, signed_in_browser};

const CERTIFICATE: &str = "SELECT certificate FROM machines.certificate_authorities";
const HASHES: &str = "SELECT secret_hash FROM machines.join_proofs";
const CREATED_AT: &str = "SELECT to_char(created_at AT TIME ZONE 'UTC', \
    'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM machines.join_proofs WHERE id = $1";
/// The same proof in a second row, with each value of the first one and a new ID.
const COPY: &str = "INSERT INTO machines.join_proofs
    SELECT (jsonb_populate_record(one, jsonb_build_object('id', gen_random_uuid()))).*
    FROM machines.join_proofs AS one WHERE one.id = $1";
const OLD_SIGN_IN: &str =
    "UPDATE access.sessions SET signed_in_at = now() - interval '15 minutes 1 second'";
const ALMOST_OLD_SIGN_IN: &str =
    "UPDATE access.sessions SET signed_in_at = now() - interval '14 minutes'";

#[tokio::test]
async fn container_a_proof_has_an_end_date_the_fingerprint_and_the_kind() -> TestResult {
    let infra = Infra::start("new_proof").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let end = end_in(&infra.database, "7 days").await?;

    let answer = create(&mut browser, &end).await?;
    // NOTE: no message shows this answer, because its body has the proof.
    assert_eq!(answer.status, 201, "Create");
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    assert_eq!(answer.header("content-type"), Some("application/json"));
    let first = NewProof::read(&answer)?;
    // The command has this address. Without `INFRA_AGENT_ADDRESS`, it is the host of `INFRA_URL` with the usual port.
    let address = answer.json()?["agent_address"].clone();
    assert_eq!(address, "127.0.0.1:8443", "agent_address");
    let created_at: String = sqlx::query_scalar(CREATED_AT)
        .bind(first.id)
        .fetch_one(pool)
        .await?;
    let expected = json!({
        "id": first.id.to_string(),
        "kind": "agent",
        "created_at": created_at,
        "expires_at": end.replace('Z', ".000000Z"),
        "withdrawn_at": null,
        "is_valid": true,
        "machine_count": 0,
    });
    assert_eq!(first.join_proof, expected);

    // The Agent compares the middle part with the certificate before it sends the proof.
    let certificate: Vec<u8> = sqlx::query_scalar(CERTIFICATE).fetch_one(pool).await?;
    let fingerprint = digest::digest(&digest::SHA256, &certificate);
    let fingerprint = URL_SAFE_NO_PAD.encode(fingerprint);
    assert_eq!(first.fingerprint, fingerprint, "the SHA-256 of the DER");
    let random = URL_SAFE_NO_PAD.decode(&first.secret);
    let random = random.map_err(|_| "the secret is not base64url without padding")?;
    let has_256_bits = first.secret.len() == 43 && random.len() == 32;
    assert!(has_256_bits, "the secret is not 256 bits in 43 signs");
    let different: BTreeSet<u8> = random.iter().copied().collect();
    assert!(different.len() >= 12, "the secret is not random");

    let hashes: Vec<Vec<u8>> = sqlx::query_scalar(HASHES).fetch_all(pool).await?;
    let has_only_the_hash = hashes == [first.hash()];
    assert!(has_only_the_hash, "the database has only the SHA-256");
    let rows = each_row(&infra.database).await?;
    // Without the hash in it, this text is not the rows and proves nothing.
    let sees_the_rows = rows.contains(&hexadecimal(&first.hash()));
    assert!(sees_the_rows, "the rows of the test have no hash");
    // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
    for (position, form) in first.plain_forms().iter().enumerate() {
        assert!(!rows.contains(form.as_str()), "a row has form {position}");
    }

    let second = new_proof(&mut browser, &infra.database, "1 day").await?;
    let is_new = second.secret != first.secret && second.id != first.id;
    assert!(is_new, "two proofs have the same secret or the same ID");
    assert_eq!(second.fingerprint, fingerprint, "one authority");
    let copied = sqlx::query(COPY).bind(first.id).execute(pool).await;
    let error = copied.err().ok_or("one hash is there two times")?;
    let state = error.as_database_error().and_then(|error| error.code());
    assert_eq!(state.as_deref(), Some("23505"), "the hash is unique");

    // A proof works for several Machines: no rule of the table ends it after some of them.
    let counted = sqlx::query(THREE_MACHINES).bind(first.id);
    assert_eq!(counted.execute(pool).await?.rows_affected(), 1);
    let listed = list(&mut browser).await?;
    let used: Vec<_> = listed
        .iter()
        .filter(|one| one["id"] == first.id.to_string())
        .map(|one| (&one["machine_count"], &one["is_valid"]))
        .collect();
    assert_eq!(used, [(&json!(3), &json!(true))]);

    let done = [IDENTITY_CREATED, PASSWORD_SET, SIGN_IN, CREATED, CREATED];
    assert_eq!(entries(&infra).await?, done);
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(first.secrets());
    secrets.extend(second.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_the_answer_to_create_has_the_address_of_the_setting() -> TestResult {
    let mut infra = Infra::start("agent_address").await?;
    let password = infra.set_password()?;
    infra.stop_program()?;
    let address = "agents.example:9443";
    let settings = [("INFRA_AGENT_ADDRESS", address)];
    infra.start_again_with(&settings).await?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let end = end_in(&infra.database, "7 days").await?;
    let answer = create(&mut browser, &end).await?;
    assert_eq!(answer.status, 201, "Create");
    assert_eq!(answer.json()?["agent_address"], address);
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(NewProof::read(&answer)?.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_an_end_date_that_is_not_permitted_is_refused() -> TestResult {
    let infra = Infra::start("end_date").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let refused_end = refused(400, "end_not_permitted");

    // By the clock of the database. One minute beside each limit, because the request needs time.
    for interval in ["-1 second", "0 seconds", "365 days 1 minute", "400 days"] {
        let end = end_in(&infra.database, interval).await?;
        let answer = create(&mut browser, &end).await?;
        assert_eq!(create_refusal(&answer), refused_end, "{interval}");
    }
    // PostgreSQL has no such year, or no such instant. The answer is still a refusal, never `not_ready`.
    for end in [
        "-009999-06-01T00:00:00Z",
        "0001-01-01T00:00:00Z",
        "1970-01-01T00:00:00Z",
        "9999-12-30T00:00:00Z",
    ] {
        let answer = create(&mut browser, end).await?;
        assert_eq!(create_refusal(&answer), refused_end, "{end}");
    }
    // An end date without an offset is no instant, so nobody can say whether it is permitted.
    let end = end_in(&infra.database, "7 days").await?;
    let without_offset = json!({"expires_at": end.trim_end_matches('Z')}).to_string();
    let with_name = json!({"expires_at": end, "name": "laptops"}).to_string();
    for (name, body) in [("no offset", without_offset), ("a name", with_name)] {
        let answer = browser.send_json("POST", PROOFS, &body).await?;
        let unreadable = refused(400, "invalid_request");
        assert_eq!(create_refusal(&answer), unreadable, "{name}");
    }
    assert_eq!(infra.database.number(PROOF_ROWS).await?, 0);

    let mut proofs = Vec::new();
    for interval in ["1 minute", "364 days 23 hours 59 minutes"] {
        proofs.push(new_proof(&mut browser, &infra.database, interval).await?);
    }
    // With another offset, the same instant. With milliseconds, as the form sends it.
    let end = end_in(&infra.database, "7 days").await?;
    let moved = end.replace('Z', ".123+00:00");
    let answer = create(&mut browser, &moved).await?;
    let with_offset = NewProof::read(&answer)?;
    let saved = &with_offset.join_proof["expires_at"];
    assert_eq!(*saved, json!(end.replace('Z', ".123000Z")));
    proofs.push(with_offset);

    assert_eq!(infra.database.number(PROOF_ROWS).await?, 3);
    // A refusal with the status 400 is no change that somebody tried, so it has no entry.
    let done = [
        IDENTITY_CREATED,
        PASSWORD_SET,
        SIGN_IN,
        CREATED,
        CREATED,
        CREATED,
    ];
    assert_eq!(entries(&infra).await?, done);
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proofs.iter().flat_map(NewProof::secrets));
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// `$1` is the length of the hash, `$2` the end after the start, and `$3` the number of Machines.
const PLANTED: &str =
    "INSERT INTO machines.join_proofs (id, secret_hash, expires_at, machine_count)
    VALUES (gen_random_uuid(), decode(repeat('00', $1), 'hex'), now() + $2::interval, $3)";

const PLANTED_AUTHORITY: &str =
    "INSERT INTO machines.certificate_authorities (id, certificate, sealed_key)
    VALUES (gen_random_uuid(), 'a certificate', decode(repeat('00', $1), 'hex'))";

#[tokio::test]
async fn container_the_database_refuses_a_row_that_is_no_proof() -> TestResult {
    let database = Database::create("no_proof").await?;
    sqlx::migrate!().run(&database.pool).await?;
    let check_violation = Some("23514".to_owned());
    for (name, length, end, machines, expected) in [
        ("a short hash", 31, "1 day", 0, &check_violation),
        ("a long hash", 33, "1 day", 0, &check_violation),
        ("no time", 32, "0 seconds", 0, &check_violation),
        ("a negative number", 32, "1 day", -1, &check_violation),
        // Each refusal above has only the cause that its name says.
        ("a proof", 32, "1 day", 0, &None),
    ] {
        let planted = sqlx::query(PLANTED).bind(length).bind(end).bind(machines);
        let error = planted.execute(&database.pool).await.err();
        let state = error.map(|error| match error.as_database_error() {
            Some(refusal) => refusal.code().unwrap_or_default().into_owned(),
            None => error.to_string(),
        });
        assert_eq!(state, *expected, "{name}");
    }
    // The nonce and the tag alone, without an encrypted key.
    for (length, expected) in [(12 + 16, &check_violation), (12 + 16 + 1, &None)] {
        let planted = sqlx::query(PLANTED_AUTHORITY).bind(length);
        let error = planted.execute(&database.pool).await.err();
        let state = error.and_then(|error| Some(error.as_database_error()?.code()?.into_owned()));
        assert_eq!(state, *expected, "a sealed key of {length} bytes");
    }
    database.remove().await
}

/// The first real entry of a refused person with a session: the refusal names the local account.
#[tokio::test]
async fn container_an_old_sign_in_cannot_change_a_proof() -> TestResult {
    let infra = Infra::start("old_sign_in").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let mut expected = vec![IDENTITY_CREATED, PASSWORD_SET, SIGN_IN, CREATED];
    let end = end_in(&infra.database, "7 days").await?;

    infra.database.change(OLD_SIGN_IN).await?;
    let too_old = refused(403, "sign_in_too_old");
    let answer = create(&mut browser, &end).await?;
    assert_eq!(create_refusal(&answer), too_old, "Create");
    expected.push("join_proof_created local_account refused sign_in_too_old");
    let answer = withdraw(&mut browser, &infra, proof.id).await?;
    assert_eq!(refusal(&answer), too_old, "Withdraw");
    expected.push("join_proof_withdrawn local_account refused sign_in_too_old");
    // The list needs the permission only, and it shows that nothing changed.
    let listed = list(&mut browser).await?;
    let valid: Vec<_> = listed.iter().map(|one| &one["is_valid"]).collect();
    assert_eq!(valid, [&json!(true)], "the proof is withdrawn, or a second");
    assert_eq!(entries(&infra).await?, expected);

    // Nobody without a session reads or changes a proof.
    let mut stranger = infra.browser();
    let signed_out = refused(401, "signed_out");
    let answer = create(&mut stranger, &end).await?;
    assert_eq!(create_refusal(&answer), signed_out, "Create");
    expected.push("join_proof_created not_signed_in refused signed_out");
    let answer = withdraw(&mut stranger, &infra, proof.id).await?;
    assert_eq!(refusal(&answer), signed_out, "Withdraw");
    expected.push("join_proof_withdrawn not_signed_in refused signed_out");
    let answer = stranger.get(PROOFS).await?;
    assert_eq!(refusal(&answer), signed_out, "the list");
    assert_eq!(infra.database.number(PROOF_ROWS).await?, 1);

    infra.database.change(ALMOST_OLD_SIGN_IN).await?;
    let second = new_proof(&mut browser, &infra.database, "7 days").await?;
    expected.push(CREATED);
    // Only a new entry of the password makes an old sign-in recent again.
    infra.database.change(OLD_SIGN_IN).await?;
    let again = browser.sign_in(&password).await?;
    assert_eq!(again.status, 201, "{again:?}");
    expected.push(SIGN_IN);
    let answer = withdraw(&mut browser, &infra, proof.id).await?;
    assert_eq!(answer.status, 204, "{answer:?}");
    expected.push(WITHDRAWN);
    assert_eq!(entries(&infra).await?, expected);

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(second.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
