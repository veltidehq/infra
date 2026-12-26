//! Sign-in and the History with the real program and PostgreSQL.
//! It runs in CI, and on a workstation with a PostgreSQL server in `INFRA_TEST_DATABASE_URL`.

mod attempts;
mod closed;
mod contract;
mod history;
mod joining;
mod running_infra;
mod tables;

use std::error::Error;
use std::num::NonZeroU32;

use aws_lc_rs::{digest, pbkdf2};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use running_infra::{Answer, Browser, Database, Infra, command};
use serde_json::{Value, json};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SESSION: &str = "__Host-infra-session";
const METHODS: &str = "/api/v1/sign-in-methods";
const SESSIONS: &str = "/api/v1/sessions";
const CURRENT: &str = "/api/v1/sessions/current";
const SESSION_ROWS: &str = "SELECT count(*) FROM access.sessions";
/// -1 without an account, so that a test cannot read "no row" as "no failure".
const FAILURES: &str =
    "SELECT coalesce(max(failed_attempts), -1)::bigint FROM access.local_accounts";
const SESSION_ROW: &str = "SELECT one::text FROM access.sessions AS one";
const TOKEN_HASH: &str = "SELECT token_hash FROM access.sessions";
const PASSWORD_HASH: &str = "SELECT password_hash FROM access.local_accounts";
const END_SESSIONS: &str = "UPDATE access.sessions SET expires_at = now() - interval '1 second'";
const BODY_LIMIT: usize = 16 * 1024;

/// What Infra says about the session of the local account directly after a sign-in.
fn administrator() -> Value {
    json!({"account": "local", "roles": ["administrator"], "is_recent": true})
}

/// The status and the code of a refusal. The code names the body when it has not the error shape of the API.
fn refusal(answer: &Answer) -> (u16, String) {
    let body = answer.json().unwrap_or_default();
    let error = &body["error"];
    let has_shape = body.as_object().is_some_and(|body| body.len() == 1)
        && error.as_object().is_some_and(|error| error.len() == 3)
        && error["message"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
        && error["details"].is_object()
        && answer.header("content-type") == Some("application/json");
    let code = error["code"].as_str().filter(|_| has_shape);
    let code = code.map_or_else(|| format!("no error shape: {}", answer.body), str::to_owned);
    (answer.status, code)
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

/// Another one each time, because CodeQL refuses a password in the code of a test too.
fn wrong_password() -> String {
    format!("a-wrong-password-{}", Uuid::now_v7())
}

/// The value of the session cookie that the browser has now.
fn session_secret(browser: &Browser) -> TestResult<String> {
    let secret = browser.cookies.get(SESSION);
    Ok(secret.ok_or("the browser has no session cookie")?.clone())
}

/// A browser that got `secret` in some way, for example a copy from before a sign-out.
fn browser_with(infra: &Infra, secret: &str) -> Browser {
    let mut browser = infra.browser();
    browser
        .cookies
        .insert(SESSION.to_owned(), secret.to_owned());
    browser
}

async fn signed_in_browser(infra: &Infra, password: &str) -> TestResult<Browser> {
    let mut browser = infra.browser();
    let answer = browser.sign_in(password).await?;
    assert_eq!(answer.status, 201, "{answer:?}");
    Ok(browser)
}

/// The cookie has exactly the attributes that keep it from page scripts, other sites and plain HTTP.
fn assert_protected(cookie: Option<&str>, seconds: u32) {
    let (pair, attributes) = cookie
        .and_then(|cookie| cookie.split_once(';'))
        .unwrap_or_default();
    // A cookie that is cleared has no value, and each other one has a value.
    assert_eq!(pair.ends_with('='), seconds == 0, "the value of the cookie");
    let mut attributes: Vec<_> = attributes.split(';').map(str::trim).collect();
    attributes.sort_unstable();
    let max_age = format!("Max-Age={seconds}");
    assert_eq!(
        attributes,
        ["HttpOnly", &max_age, "Path=/", "SameSite=Strict", "Secure"]
    );
}

/// The database has a random salt and PBKDF2-HMAC-SHA256 with 600,000 rounds. Gives the salt.
async fn assert_only_the_hash_is_stored(infra: &Infra, password: &str) -> TestResult<Vec<u8>> {
    let question = "SELECT password_salt, password_hash FROM access.local_accounts";
    let accounts: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(question)
        .fetch_all(&infra.database.pool)
        .await?;
    let [(salt, hash)] = &accounts[..] else {
        return Err(format!("{} local accounts", accounts.len()).into());
    };
    assert!(salt.len() >= 16, "the salt has {} bytes", salt.len());
    let rounds = NonZeroU32::new(600_000).ok_or("no rounds")?;
    let mut expected = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        salt,
        password.as_bytes(),
        &mut expected,
    );
    // NOTE: no message shows the hash, because CodeQL refuses a secret in the output of a test too.
    let is_expected = hash[..] == expected;
    assert!(is_expected, "the hash is not PBKDF2 with 600,000 rounds");
    Ok(salt.clone())
}

/// The cookie values of the browsers and the hash of each, for the check that the log has no secret.
fn secrets(passwords: &[&str], browsers: &[&Browser]) -> Vec<String> {
    let mut secrets: Vec<_> = passwords.iter().map(|&one| one.to_owned()).collect();
    for browser in browsers {
        for value in &browser.cookie_values {
            let hash = digest::digest(&digest::SHA256, value.as_bytes());
            secrets.extend(forms_in_a_log(hash.as_ref()));
            secrets.push(value.clone());
        }
    }
    secrets
}

/// The forms in which a log can show a hash: hexadecimal digits, a list of numbers and base64.
fn forms_in_a_log(hash: &[u8]) -> [String; 4] {
    [
        hash.iter().map(|byte| format!("{byte:02x}")).collect(),
        format!("{hash:?}"),
        STANDARD_NO_PAD.encode(hash),
        URL_SAFE_NO_PAD.encode(hash),
    ]
}

#[tokio::test]
async fn container_nobody_signs_in_before_the_password_is_set() -> TestResult {
    let infra = Infra::start("no_password").await?;
    let mut browser = infra.browser();
    let methods = browser.get(METHODS).await?;
    assert_eq!(methods.status, 200, "{methods:?}");
    assert_eq!(methods.json()?, json!({"local_account": "no_password"}));
    assert_eq!(methods.header("cache-control"), Some("no-store"));

    // More guesses than the limit of a set password: nothing can block an account that does not exist.
    let guesses: Vec<_> = (0..12).map(|_| wrong_password()).collect();
    let mut bodies = Vec::new();
    for guess in guesses.iter().chain([&String::new()]) {
        let answer = browser.sign_in(guess).await?;
        assert_eq!(refusal(&answer), refused(401, "sign_in_refused"));
        assert_eq!(answer.headers("set-cookie"), [""; 0], "no cookie");
        bodies.push(answer.body);
    }
    bodies.dedup();
    assert_eq!(bodies.len(), 1, "each refusal has the same body");

    let current = browser.get(CURRENT).await?;
    assert_eq!(refusal(&current), refused(401, "signed_out"));
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 0);
    infra.stop_without_a_secret_in_the_log(&guesses).await
}

#[tokio::test]
async fn container_the_command_sets_a_new_password_and_ends_the_sessions() -> TestResult {
    let infra = Infra::start("command").await?;
    let mut first = infra.browser();
    let before = first.sign_in(&wrong_password()).await?;
    assert_eq!(refusal(&before), refused(401, "sign_in_refused"));

    let old = infra.set_password()?;
    let methods = first.get(METHODS).await?;
    assert_eq!(methods.json()?, json!({"local_account": "on"}));
    let ready = first.get("/readyz").await?;
    assert_eq!(ready.status, 200, "the Server works beside the command");
    let old_salt = assert_only_the_hash_is_stored(&infra, &old).await?;

    let wrong = first.sign_in(&wrong_password()).await?;
    assert_eq!(
        (wrong.status, &wrong.body),
        (before.status, &before.body),
        "no answer says whether a password is set"
    );
    let mut second = infra.browser();
    for browser in [&mut first, &mut second] {
        let answer = browser.sign_in(&old).await?;
        assert_eq!(answer.status, 201, "{answer:?}");
    }
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 2);

    let new = infra.set_password()?;
    assert!(new != old, "the command showed the same password again");
    let new_salt = assert_only_the_hash_is_stored(&infra, &new).await?;
    assert!(new_salt != old_salt, "each password has a salt of its own");
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 0);
    for browser in [&mut first, &mut second] {
        let current = browser.get(CURRENT).await?;
        assert_eq!(refusal(&current), refused(401, "signed_out"));
    }
    let with_old = first.sign_in(&old).await?;
    assert_eq!(refusal(&with_old), refused(401, "sign_in_refused"));
    let with_new = first.sign_in(&new).await?;
    assert_eq!(with_new.status, 201, "{with_new:?}");

    let secrets = secrets(&[&old, &new], &[&first, &second]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_the_command_refuses_a_database_without_the_tables() -> TestResult {
    let database = Database::create("no_tables").await?;
    let output = command(&database.url, &["set-password"])?;
    let shown = String::from_utf8_lossy(&output.stdout);
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert_eq!(shown, "", "no password and no log on the standard output");
    assert_eq!(said.trim_end().lines().count(), 1, "one sentence: {said}");
    let names_the_repair = said.to_lowercase().contains("start the server first");
    assert!(names_the_repair, "{said}");
    let schemas = "SELECT count(*) FROM pg_namespace WHERE nspname = 'access'";
    let schemas = database.number(schemas).await?;
    assert_eq!(schemas, 0, "the command runs no migration");
    database.remove().await
}

#[tokio::test]
async fn container_the_administrator_signs_in() -> TestResult {
    let infra = Infra::start("signs_in").await?;
    let password = infra.set_password()?;
    let mut browser = infra.browser();
    let signed_in = browser.sign_in(&password).await?;
    assert_eq!(signed_in.status, 201, "{signed_in:?}");
    assert_eq!(signed_in.json()?, administrator());
    assert_protected(signed_in.cookie(SESSION), 43200);
    assert_eq!(signed_in.header("cache-control"), Some("no-store"));

    let secret = session_secret(&browser)?;
    let is_base64url = |sign: u8| sign.is_ascii_alphanumeric() || sign == b'-' || sign == b'_';
    let has_256_bits = secret.len() == 43 && secret.bytes().all(is_base64url);
    assert!(
        has_256_bits,
        "the cookie value is not 256 bits in base64url"
    );
    let hashes: Vec<Vec<u8>> = sqlx::query_scalar(TOKEN_HASH)
        .fetch_all(&infra.database.pool)
        .await?;
    let hash = digest::digest(&digest::SHA256, secret.as_bytes());
    let has_only_the_hash = hashes == [hash.as_ref()];
    assert!(has_only_the_hash, "the database has only the SHA-256");
    let row = infra.database.text(SESSION_ROW).await?;
    assert!(!row.contains(&secret), "a column has the cookie value");
    let seconds =
        "SELECT extract(epoch FROM expires_at - signed_in_at)::bigint FROM access.sessions";
    assert_eq!(infra.database.number(seconds).await?, 12 * 60 * 60);

    let current = browser.get(CURRENT).await?;
    assert_eq!(current.status, 200, "{current:?}");
    assert_eq!(current.json()?, administrator());
    assert_eq!(current.header("cache-control"), Some("no-store"));

    // The first sign changes, because the last one of 43 has bits that are not part of the 256.
    let first_sign = if secret.starts_with('A') { "B" } else { "A" };
    let changed = format!("{first_sign}{}", &secret[1..]);
    for unknown in [changed.as_str(), "AAAAA", "not-base64url!"] {
        let current = browser_with(&infra, unknown).get(CURRENT).await?;
        assert_eq!(refusal(&current), refused(401, "signed_out"));
        let repeats_it = current.body.contains(unknown);
        assert!(!repeats_it, "the answer has the cookie value");
    }

    let again = browser.sign_in(&password).await?;
    assert_eq!(again.status, 201, "{again:?}");
    assert!(session_secret(&browser)? != secret, "no new cookie value");
    let rows = infra.database.number(SESSION_ROWS).await?;
    assert_eq!(rows, 1, "a sign-in ends the session that the browser sent");
    let with_old = browser_with(&infra, &secret).get(CURRENT).await?;
    assert_eq!(refusal(&with_old), refused(401, "signed_out"));

    infra.database.change(END_SESSIONS).await?;
    let ended = browser.get(CURRENT).await?;
    assert_eq!(refusal(&ended), refused(401, "signed_out"));
    let other = signed_in_browser(&infra, &password).await?;
    let rows = infra.database.number(SESSION_ROWS).await?;
    assert_eq!(rows, 1, "a sign-in removes each ended session");

    let mut secrets = secrets(&[&password], &[&browser, &other]);
    let password_hash: Vec<u8> = sqlx::query_scalar(PASSWORD_HASH)
        .fetch_one(&infra.database.pool)
        .await?;
    secrets.extend(forms_in_a_log(&password_hash));
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_request_that_infra_cannot_read_is_no_attempt() -> TestResult {
    let infra = Infra::start("bad_input").await?;
    let password = infra.set_password()?;
    let own = infra.url.clone();
    let mut browser = infra.browser();

    let good = json!({ "password": password }).to_string();
    let with_name = json!({"password": password, "name": "administrator"}).to_string();
    let as_form = format!("password={password}");
    let as_list = json!([password]).to_string();
    // A JSON error repeats the password at these two places, so the log at the end must not have it.
    let as_text = json!(password).to_string();
    let as_field = json!({ password.as_str(): "" }).to_string();
    // The longest body that Infra reads, and one byte more.
    let padding = BODY_LIMIT - r#"{"password":""}"#.len();
    let longest = json!({"password": "x".repeat(padding)}).to_string();
    let too_long = json!({"password": "x".repeat(padding + 1)}).to_string();
    assert_eq!(
        (longest.len(), too_long.len()),
        (BODY_LIMIT, BODY_LIMIT + 1)
    );

    let json = "application/json";
    let unreadable = [
        ("no JSON", Some((json, as_form.as_str()))),
        ("an unknown field", Some((json, with_name.as_str()))),
        ("a list", Some((json, as_list.as_str()))),
        ("only a text", Some((json, as_text.as_str()))),
        ("the password as a field", Some((json, as_field.as_str()))),
        ("another Content-Type", Some(("text/plain", good.as_str()))),
        (
            "a form",
            Some(("application/x-www-form-urlencoded", as_form.as_str())),
        ),
        ("no Content-Type", Some(("", good.as_str()))),
        (
            "a password that is no text",
            Some((json, r#"{"password":1}"#)),
        ),
        ("no password", Some((json, "{}"))),
        ("no body", None),
        ("above 16 KiB", Some((json, too_long.as_str()))),
    ];
    for (name, content) in unreadable {
        let answer = browser
            .send_body("POST", SESSIONS, &[&own], content)
            .await?;
        assert_eq!(refusal(&answer), refused(400, "invalid_request"), "{name}");
        assert_eq!(answer.headers("set-cookie"), [""; 0], "{name}");
        let repeats_it = answer.body.contains(&password);
        assert!(!repeats_it, "{name}: the answer has the password");
    }
    assert_eq!(infra.database.number(FAILURES).await?, 0);
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 0);

    let read = browser.send_json("POST", SESSIONS, &longest).await?;
    assert_eq!(refusal(&read), refused(401, "sign_in_refused"));
    let failures = infra.database.number(FAILURES).await?;
    assert_eq!(failures, 1, "a wrong password of 16 KiB is an attempt");
    let signed_in = browser.sign_in(&password).await?;
    assert_eq!(signed_in.status, 201, "{signed_in:?}");

    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// Each row of each table with its version, which also changes when a write keeps the values.
/// NOTE: all tables of the database, so that a table of a later story needs no change here.
const ROWS: &str = "SELECT coalesce(string_agg(query_to_xml(\
        format('SELECT xmin, * FROM %I.%I', schemaname, tablename), true, false, '')::text, \
        '' ORDER BY schemaname, tablename), '') \
    FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')";

#[tokio::test]
async fn container_a_read_changes_nothing() -> TestResult {
    let operations = contract::read(&contract::file()?)?;
    let is_read = |operation: &&contract::Operation| operation.method == "GET";
    let reads: Vec<_> = operations.iter().filter(is_read).collect();
    let reads: Vec<_> = reads.iter().map(|read| read.path.as_str()).collect();
    for known in [METHODS, CURRENT, "/api/v1/history-entries"] {
        assert!(reads.contains(&known), "{known} in {reads:?}");
    }

    let infra = Infra::start("reads").await?;
    let without_account = infra.database.text(ROWS).await?;
    let mut browser = infra.browser();
    let read_all = async |browser: &mut Browser, state: &str| -> TestResult<u16> {
        let before = infra.database.text(ROWS).await?;
        let mut session_status = 0;
        for path in &reads {
            assert!(!path.contains('{'), "this test has no value for {path}");
            let answer = browser.get(path).await?;
            if *path == CURRENT {
                session_status = answer.status;
            }
            let head = browser.send("HEAD", path, &[]).await?;
            assert_eq!(head.status, answer.status, "HEAD {path}, {state}");
        }
        let after = infra.database.text(ROWS).await?;
        let is_same = before == after;
        assert!(is_same, "a read changed a row, {state}");
        Ok(session_status)
    };
    assert_eq!(read_all(&mut browser, "before a password").await?, 401);

    let password = infra.set_password()?;
    let failed = browser.sign_in(&wrong_password()).await?;
    assert_eq!(refusal(&failed), refused(401, "sign_in_refused"));
    let mut browser = signed_in_browser(&infra, &password).await?;
    let failed = infra.browser().sign_in(&wrong_password()).await?;
    assert_eq!(refusal(&failed), refused(401, "sign_in_refused"));
    let sees_writes = infra.database.text(ROWS).await? != without_account;
    assert!(sees_writes, "the rows are the same after a sign-in");
    assert_eq!(read_all(&mut browser, "with a session").await?, 200);

    infra.database.change(END_SESSIONS).await?;
    assert_eq!(read_all(&mut browser, "with an ended session").await?, 401);
    let rows = infra.database.number(SESSION_ROWS).await?;
    assert_eq!(rows, 1, "a read does not remove an ended session");

    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_sign_in_is_recent_for_15_minutes() -> TestResult {
    let infra = Infra::start("recent").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;

    let almost =
        "UPDATE access.sessions SET signed_in_at = now() - interval '14 minutes 50 seconds'";
    let older = "UPDATE access.sessions SET signed_in_at = now() - interval '15 minutes 1 second'";
    for (move_sign_in, is_recent) in [(almost, true), (older, false)] {
        infra.database.change(move_sign_in).await?;
        let current = browser.get(CURRENT).await?;
        assert_eq!(current.status, 200, "{current:?}");
        let mut expected = administrator();
        expected["is_recent"] = json!(is_recent);
        assert_eq!(current.json()?, expected, "{move_sign_in}");
    }
    // Only a new entry of the password makes the sign-in recent again.
    let again = browser.sign_in(&password).await?;
    assert_eq!(again.json()?, administrator());
    assert_eq!(browser.get(CURRENT).await?.json()?, administrator());

    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_sign_out_ends_only_this_session() -> TestResult {
    let infra = Infra::start("sign_out").await?;
    let password = infra.set_password()?;
    let mut other = signed_in_browser(&infra, &password).await?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let copy = session_secret(&browser)?;
    assert!(copy != session_secret(&other)?, "two sessions, one value");
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 2);

    let own = infra.url.clone();
    let out = browser.send("DELETE", CURRENT, &[&own]).await?;
    assert_eq!((out.status, out.body.as_str()), (204, ""));
    assert_protected(out.cookie(SESSION), 0);
    assert!(!browser.cookies.contains_key(SESSION), "the cookie stays");
    let rows = infra.database.number(SESSION_ROWS).await?;
    assert_eq!(rows, 1, "the row of the session is deleted");
    let current = other.get(CURRENT).await?;
    assert_eq!(current.status, 200, "a sign-out ends only its own session");

    let mut with_copy = browser_with(&infra, &copy);
    for (method, origins) in [("GET", &[][..]), ("DELETE", &[own.as_str()][..])] {
        let answer = with_copy.send(method, CURRENT, origins).await?;
        assert_eq!(refusal(&answer), refused(401, "signed_out"), "{method}");
    }
    let without_cookie = infra.browser().send("DELETE", CURRENT, &[&own]).await?;
    assert_eq!(refusal(&without_cookie), refused(401, "signed_out"));
    assert_eq!(infra.database.number(SESSION_ROWS).await?, 1);

    let secrets = secrets(&[&password, &copy], &[&browser, &other]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
