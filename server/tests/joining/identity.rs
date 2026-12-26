//! The identity of the Server: one certificate authority at the first start, and a master key that must fit it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use serde_json::Value;
use tokio::time::sleep;
use uuid::Uuid;
use x509_parser::parse_x509_certificate;

use super::IDENTITY_CREATED;
use crate::history::saved_together::{COMMIT_FAILS, ENTRY_FAILS, ENTRY_IS_LOST, LOSS, REFUSAL};
use crate::history::{ENTRIES, entries};
use crate::running_infra::{Database, Infra, Stopped, guard, master_key, start_that_stops};
use crate::{TestResult, forms_in_a_log};

const AUTHORITIES: &str = "SELECT count(*) FROM machines.certificate_authorities";
const AUTHORITY: &str = "SELECT id, certificate, sealed_key FROM machines.certificate_authorities";
/// The row with its version, which also changes when a write keeps the values.
const ROW: &str = "SELECT one.xmin::text || one::text FROM machines.certificate_authorities AS one";
const ENTRY_ROWS: &str = "SELECT count(*) FROM history.entries";
const REPLACE: &str =
    "UPDATE machines.certificate_authorities SET id = $1, certificate = $2, sealed_key = $3";
/// A second authority, with another value in each column that the test knows.
const SECOND: &str = "INSERT INTO machines.certificate_authorities
    SELECT (jsonb_populate_record(one, jsonb_build_object(
        'id', gen_random_uuid(),
        'certificate', one.certificate || '\\x00'::bytea,
        'sealed_key', sha256(one.sealed_key) || one.sealed_key))).*
    FROM machines.certificate_authorities AS one";
/// The nonce and the tag of AES-256-GCM, and a private key of 256 bits or more.
const SMALLEST_SEALED_KEY: usize = 12 + 16 + 32;
const CERTIFICATE_SIGNING_ONLY: u16 = 1 << 5;
const CENTURY: i64 = 100 * 365 * 24 * 60 * 60;
const NOT_FITTING: &str = "the master key does not fit this database";

type Authority = (Uuid, Vec<u8>, Vec<u8>);

async fn authority(database: &Database) -> TestResult<Authority> {
    Ok(sqlx::query_as(AUTHORITY).fetch_one(&database.pool).await?)
}

/// Each form in which a row can have a private key that is not encrypted.
/// NOTE: PKCS#8 and SEC1 of this library have the public key in them, and PEM has this title.
fn plain_key_forms(public_key: &[u8]) -> Vec<String> {
    let title = "PRIVATE KEY";
    let mut forms = vec![title.to_owned()];
    forms.extend(forms_in_a_log(title.as_bytes()));
    forms.extend(forms_in_a_log(public_key));
    forms
}

/// The certificate is one for an authority that can only sign the certificates of Servers and Agents.
fn assert_is_an_authority(certificate: &[u8]) -> TestResult<Vec<u8>> {
    let (rest, read) =
        parse_x509_certificate(certificate).map_err(|_| "the certificate is not X.509 in DER")?;
    assert!(rest.is_empty(), "bytes after the certificate");
    assert_eq!(read.subject(), read.issuer(), "it signs itself");
    let constraints = read.basic_constraints()?.ok_or("no basic constraints")?;
    let limits = (
        constraints.critical,
        constraints.value.ca,
        constraints.value.path_len_constraint,
    );
    assert_eq!(limits, (true, true, Some(0)), "an authority below it");
    let usage = read.key_usage()?.ok_or("no key usage")?;
    assert_eq!(usage.value.flags, CERTIFICATE_SIGNING_ONLY, "the key usage");
    // An end date would cut off all Agents at one time, and a wrong clock must not do that either.
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let validity = read.validity();
    let (begin, end) = (
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    );
    assert!(begin < now - CENTURY / 100, "it began at {begin}");
    assert!(end > now + CENTURY, "it ends at {end}");
    Ok(read.public_key().subject_public_key.data.to_vec())
}

/// The cause of the one error line of a start that stopped.
fn cause_of(stopped: &Stopped) -> TestResult<String> {
    let lines = stopped.log.lines().map(serde_json::from_str::<Value>);
    let lines: Vec<Value> = lines.collect::<Result<_, _>>()?;
    let errors: Vec<_> = lines
        .iter()
        .filter(|line| line["level"] == "ERROR")
        .collect();
    let [error] = errors[..] else {
        return Err(format!("{} error lines:\n{}", errors.len(), stopped.log).into());
    };
    Ok(error["cause"].as_str().unwrap_or_default().to_owned())
}

#[tokio::test]
async fn container_the_first_start_makes_one_certificate_authority() -> TestResult {
    let mut infra = Infra::start("first_start").await?;
    assert_eq!(infra.database.number(AUTHORITIES).await?, 1);
    assert_eq!(entries(&infra).await?, [IDENTITY_CREATED]);

    let (_, certificate, sealed_key) = authority(&infra.database).await?;
    let public_key = assert_is_an_authority(&certificate)?;
    let is_long_enough = sealed_key.len() >= SMALLEST_SEALED_KEY;
    assert!(
        is_long_enough,
        "{} bytes are no sealed key",
        sealed_key.len()
    );
    // The certificate has the public key. No other value of the row has a part of a key that is not encrypted.
    let row = infra.database.text(ROW).await?;
    let [hexadecimal, ..] = forms_in_a_log(&certificate);
    assert!(row.contains(&hexadecimal), "the row of the test is another");
    let row_without_certificate = row.replace(&hexadecimal, "");
    for (position, form) in plain_key_forms(&public_key).iter().enumerate() {
        let has_it = row_without_certificate.contains(form.as_str());
        assert!(!has_it, "the row has form {position} of a plain key");
    }

    // The same authority after each start, and nothing writes its row again.
    infra.stop_program()?;
    infra.start_again().await?;
    assert_eq!(infra.database.text(ROW).await?, row, "a second start");
    assert_eq!(entries(&infra).await?, [IDENTITY_CREATED]);

    let second = sqlx::query(SECOND).execute(&infra.database.pool).await;
    let error = second.err().ok_or("the database has two authorities")?;
    let state = error.as_database_error().and_then(|error| error.code());
    assert_eq!(state.as_deref(), Some("23505"), "at most one authority");
    assert_eq!(infra.database.number(AUTHORITIES).await?, 1);
    let key = [infra.master_key.clone()];
    infra.stop_without_a_secret_in_the_log(&key).await
}

/// `Infra::start` installs the guard after the first start, so this test is the guard of that start.
#[tokio::test]
async fn container_a_first_start_without_its_entry_makes_no_certificate_authority() -> TestResult {
    let database = Database::create("identity_entry").await?;
    // The tables first, so that the entry of the first start can fail.
    sqlx::migrate!().run(&database.pool).await?;
    for function in [REFUSAL, LOSS] {
        sqlx::raw_sql(function).execute(&database.pool).await?;
    }
    let key = master_key()?;
    for planted in [ENTRY_FAILS, ENTRY_IS_LOST, COMMIT_FAILS] {
        let name = planted.name;
        sqlx::raw_sql(planted.plant).execute(&database.pool).await?;
        let stopped = start_that_stops(&database, &key).await?;
        assert_eq!(stopped.code, Some(1), "{name}: {}", stopped.log);
        assert!(!stopped.log.contains("panicked"), "{name}: {}", stopped.log);
        assert_eq!(database.number(AUTHORITIES).await?, 0, "{name}");
        assert_eq!(database.number(ENTRY_ROWS).await?, 0, "{name}");
        sqlx::raw_sql(planted.remove)
            .execute(&database.pool)
            .await?;
    }

    // Without a planted failure the start passes, so each failure above had that cause.
    let infra = Infra::start_with(database).await?;
    assert_eq!(infra.database.number(AUTHORITIES).await?, 1);
    assert_eq!(entries(&infra).await?, [IDENTITY_CREATED]);
    let keys = [key, infra.master_key.clone()];
    infra.stop_without_a_secret_in_the_log(&keys).await
}

/// The write of the authority answers after 8 s, and the start gives its identity 5 s.
const LATE_AUTHORITY: &str = "
    CREATE FUNCTION machines.answer_late() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN PERFORM pg_sleep(8); RETURN new; END $$;
    CREATE TRIGGER answer_late BEFORE INSERT ON machines.certificate_authorities
        FOR EACH ROW EXECUTE FUNCTION machines.answer_late();";
const NOT_LATE: &str = "DROP FUNCTION machines.answer_late() CASCADE"; // with its trigger
/// The late write keeps the lock of its Server until PostgreSQL sees that the program is gone.
const SERVER_LOCKS: &str = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'
    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";

/// Without the limit, the program waits with the lock and then listens, so `start_that_stops` fails.
#[tokio::test]
async fn container_a_start_stops_when_the_database_answers_late_for_the_identity() -> TestResult {
    let database = Database::create("late_identity").await?;
    sqlx::migrate!().run(&database.pool).await?;
    let late = sqlx::raw_sql(LATE_AUTHORITY);
    late.execute(&database.pool).await?;
    let stopped = start_that_stops(&database, &master_key()?).await?;
    assert_eq!(stopped.code, Some(1), "{}", stopped.log);
    let cause = cause_of(&stopped)?;
    let names_the_limit = cause.contains("identity of this Server: no answer in 5 s");
    assert!(names_the_limit, "{cause}");
    // The write that the program gave up is not saved. The next start fails when the lock stays.
    let mut tries = 0..200;
    while database.number(SERVER_LOCKS).await? > 0 && tries.next().is_some() {
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(database.number(AUTHORITIES).await?, 0);
    assert_eq!(database.number(ENTRY_ROWS).await?, 0);

    sqlx::raw_sql(NOT_LATE).execute(&database.pool).await?;
    let infra = Infra::start_with(database).await?;
    assert_eq!(entries(&infra).await?, [IDENTITY_CREATED]);
    let key = [infra.master_key.clone()];
    infra.stop_without_a_secret_in_the_log(&key).await
}

/// The last migration of the version without a master key.
const VERSION_BEFORE: i64 = 3;
const OLD_ENTRIES: &str = "INSERT INTO history.entries (id, action, person, result, refusal) VALUES
    (gen_random_uuid(), 'password_set', 'host_command', 'done', NULL),
    (gen_random_uuid(), 'sign_in', 'local_account', 'done', NULL),
    (gen_random_uuid(), 'sign_out', 'not_signed_in', 'refused', 'wrong_origin')";

#[tokio::test]
async fn container_an_upgrade_makes_the_certificate_authority() -> TestResult {
    let database = Database::create("upgrade").await?;
    let migrations = sqlx::migrate!();
    migrations.run_to(VERSION_BEFORE, &database.pool).await?;
    sqlx::raw_sql(OLD_ENTRIES).execute(&database.pool).await?;
    let old: Vec<String> = sqlx::query_scalar(ENTRIES)
        .fetch_all(&database.pool)
        .await?;
    assert_eq!(old.len(), 3);

    let infra = Infra::start_with(database).await?;
    assert_eq!(infra.database.number(AUTHORITIES).await?, 1);
    let expected: Vec<_> = old.into_iter().chain([IDENTITY_CREATED.into()]).collect();
    assert_eq!(entries(&infra).await?, expected);
    let key = [infra.master_key.clone()];
    infra.stop_without_a_secret_in_the_log(&key).await
}

/// Somebody who can write to the database must not give Infra another identity, and a wrong key must not make a new one.
#[tokio::test]
async fn container_a_master_key_that_does_not_fit_stops_the_start() -> TestResult {
    let mut infra = Infra::start("key_fits").await?;
    let (id, certificate, sealed_key) = authority(&infra.database).await?;
    infra.stop_program()?;

    let mut changed_key = sealed_key.clone();
    *changed_key.last_mut().ok_or("no sealed key")? ^= 1;
    let mut changed_certificate = certificate.clone();
    *changed_certificate.last_mut().ok_or("no certificate")? ^= 1;
    // A certificate that is good in itself, as somebody makes who wants Agents to trust another Server.
    let mut foreign = CertificateParams::default();
    foreign.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let foreign = foreign.self_signed(&KeyPair::generate()?)?.der().to_vec();
    let other_key = master_key()?;
    let own_key = infra.master_key.clone();
    let good = (id, certificate.clone(), sealed_key.clone());
    let starts: [(&str, &str, Authority); 5] = [
        ("another master key", &other_key, good.clone()),
        (
            "a changed sealed key",
            &own_key,
            (id, certificate.clone(), changed_key),
        ),
        (
            "a changed ID",
            &own_key,
            (Uuid::now_v7(), certificate, sealed_key.clone()),
        ),
        (
            "a changed certificate",
            &own_key,
            (id, changed_certificate, sealed_key.clone()),
        ),
        (
            "the certificate of another authority",
            &own_key,
            (id, foreign, sealed_key),
        ),
    ];
    for (name, key, (id, certificate, sealed_key)) in starts {
        let replaced = sqlx::query(REPLACE)
            .bind(id)
            .bind(certificate)
            .bind(sealed_key);
        let replaced = replaced.execute(&infra.database.pool).await?;
        assert_eq!(replaced.rows_affected(), 1, "{name}");
        let row = infra.database.text(ROW).await?;

        let stopped = start_that_stops(&infra.database, key).await?;
        assert_eq!(stopped.code, Some(1), "{name}: {}", stopped.log);
        let cause = cause_of(&stopped)?;
        let names_the_repair = cause.contains(NOT_FITTING) && cause.contains("INFRA_MASTER_KEY");
        assert!(names_the_repair, "{name}: {cause}");
        // The row stays, and Infra makes no second authority and no entry.
        assert_eq!(infra.database.text(ROW).await?, row, "{name}");
        assert_eq!(infra.database.number(ENTRY_ROWS).await?, 1, "{name}");
    }

    // With the first row and the first key the start passes, so each failure above had that cause.
    let (id, certificate, sealed_key) = good;
    let replaced = sqlx::query(REPLACE)
        .bind(id)
        .bind(certificate)
        .bind(sealed_key);
    let replaced = replaced.execute(&infra.database.pool).await?;
    assert_eq!(replaced.rows_affected(), 1);
    infra.start_again().await?;
    assert_eq!(entries(&infra).await?, [IDENTITY_CREATED]);
    guard::check(&infra.database.pool).await?;
    infra.stop_without_a_secret_in_the_log(&[other_key]).await
}
