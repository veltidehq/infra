//! Refused requests: the entry of each one, the limit against a flood, and a browser that leaves.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::sleep;

use super::saved_together::{ENTRY_FAILS, REFUSAL};
use super::{PASSWORD_SET, entries};
use crate::contract;
use crate::joining::{IDENTITY_CREATED, address_of};
use crate::running_infra::{Infra, assert_no_secret, guard};
use crate::{
    CURRENT, FAILURES, SESSIONS, TestResult, refusal, refused, secrets, signed_in_browser,
    wrong_password,
};

const EVIL: &str = "https://evil.example";
const JSON: &str = "application/json";
const BLOCK: &str = "UPDATE access.local_accounts SET blocked_until = now() + interval '1 minute'";
const END_BLOCK: &str =
    "UPDATE access.local_accounts SET blocked_until = now() - interval '1 second'";
/// Without a session, Infra keeps this number of refusals of one code in 10 minutes.
const LIMIT: usize = 10;
const FLOOD: usize = 12;

fn entry(action: &str, code: &str) -> String {
    format!("{action} not_signed_in refused {code}")
}

#[tokio::test]
async fn container_each_refused_change_has_an_entry() -> TestResult {
    let mut infra = Infra::start("refused").await?;
    let own = infra.url.clone();
    let mut browser = infra.browser();
    let mut expected = vec![IDENTITY_CREATED.to_owned()];

    let no_password = browser.sign_in(&wrong_password()).await?;
    assert_eq!(refusal(&no_password), refused(401, "sign_in_refused"));
    expected.push(entry("sign_in", "sign_in_refused"));
    let password = infra.set_password()?;
    expected.push(PASSWORD_SET.to_owned());
    let wrong = browser.sign_in(&wrong_password()).await?;
    let same = (no_password.status, &no_password.body);
    assert_eq!((wrong.status, &wrong.body), same, "one answer for both");
    expected.push(entry("sign_in", "sign_in_refused"));

    infra.database.change(BLOCK).await?;
    let blocked = browser.sign_in(&password).await?;
    assert_eq!(refusal(&blocked), refused(429, "too_many_attempts"));
    assert!(blocked.header("retry-after").is_some(), "{blocked:?}");
    expected.push(entry("sign_in", "too_many_attempts"));
    infra.database.change(END_BLOCK).await?;

    let no_session = browser.send("DELETE", CURRENT, &[&own]).await?;
    assert_eq!(refusal(&no_session), refused(401, "signed_out"));
    expected.push(entry("sign_out", "signed_out"));

    // Each change of the contract, also of a later story: a refusal has the action that the operation declares.
    let operations = contract::read(&contract::file()?)?;
    let changes = operations.iter();
    let changes = changes.filter_map(|one| Some((one, one.history.as_ref()?)));
    for (place, (operation, action)) in changes.enumerate() {
        // The limit of one code would hide a change, and each start of the Server begins it again.
        if place > 0 && place.is_multiple_of(LIMIT - 1) {
            infra.stop_program()?;
            infra.start_again().await?;
        }
        let (method, path) = (operation.method.as_str(), address_of(&operation.path));
        let other_site = browser.send(method, &path, &[EVIL]).await?;
        assert_eq!(refusal(&other_site), refused(403, "wrong_origin"));
        expected.push(entry(action, "wrong_origin"));
    }
    for known in ["sign_in", "sign_out"] {
        assert!(expected.contains(&entry(known, "wrong_origin")), "{known}");
    }
    assert_eq!(entries(&infra).await?, expected);

    // No entry: a read, a request that Infra cannot read, and an address or a method that is no operation.
    let unread = Some((JSON, "{}"));
    for (method, path, origin, content, answer) in [
        ("GET", CURRENT, EVIL, None, (401, "signed_out")),
        (
            "POST",
            SESSIONS,
            own.as_str(),
            unread,
            (400, "invalid_request"),
        ),
        (
            "POST",
            "/api/v1/unknown",
            own.as_str(),
            None,
            (404, "not_found"),
        ),
        ("POST", "/api/v1/unknown", EVIL, None, (403, "wrong_origin")),
        (
            "PUT",
            CURRENT,
            own.as_str(),
            None,
            (405, "method_not_allowed"),
        ),
        ("PUT", CURRENT, EVIL, None, (403, "wrong_origin")),
    ] {
        let said = browser.send_body(method, path, &[origin], content).await?;
        let answer = refused(answer.0, answer.1);
        assert_eq!(refusal(&said), answer, "{method} {path}");
    }
    let head = browser.send("HEAD", CURRENT, &[]).await?;
    assert_eq!(head.status, 401, "{head:?}");
    assert_eq!(entries(&infra).await?, expected);

    let browser = signed_in_browser(&infra, &password).await?;
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// Says whether the log has a warning with these two values, for the person who looks for the entry.
fn has_warning(log: &str, action: &str, code: &str) -> bool {
    let mut lines = log
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok());
    lines.any(|line: Value| {
        let has = |wanted: &str| {
            let mut values = line.as_object().into_iter().flat_map(|line| line.values());
            values.any(|value| *value == wanted)
        };
        line["level"] == "WARN" && has(action) && has(code)
    })
}

/// The refusal comes from before the entry, so a database that cannot save the entry must not change it.
#[tokio::test]
async fn container_a_refusal_stays_when_its_entry_fails() -> TestResult {
    let infra = Infra::start("refusal_stays").await?;
    let pool = &infra.database.pool;
    let password = infra.set_password()?;
    let mut browser = infra.browser();
    let with_entry = browser.sign_in(&wrong_password()).await?;
    assert_eq!(refusal(&with_entry), refused(401, "sign_in_refused"));
    let before = entries(&infra).await?;
    assert_eq!(before.len(), 3, "{before:?}");
    assert!(!has_warning(&infra.log()?, "sign_in", "sign_in_refused"));

    for statement in [REFUSAL, ENTRY_FAILS.plant] {
        sqlx::raw_sql(statement).execute(pool).await?;
    }
    let start = Instant::now();
    let without_entry = browser.sign_in(&wrong_password()).await?;
    let same = (with_entry.status, &with_entry.body);
    assert_eq!((without_entry.status, &without_entry.body), same);
    // The count of the attempt is saved, so the entry of a refusal has a transaction of its own.
    assert_eq!(infra.database.number(FAILURES).await?, 2);
    let other_site = browser.send("DELETE", CURRENT, &[EVIL]).await?;
    assert_eq!(refusal(&other_site), refused(403, "wrong_origin"));
    // The page waits 5 s before it says that Infra gave no answer.
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(entries(&infra).await?, before);
    let log = infra.log()?;
    assert!(has_warning(&log, "sign_in", "sign_in_refused"), "{log}");
    assert!(has_warning(&log, "sign_out", "wrong_origin"), "{log}");

    sqlx::raw_sql(ENTRY_FAILS.remove).execute(pool).await?;
    let browser = signed_in_browser(&infra, &password).await?;
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// Nobody can delete an entry, so without a limit everybody who can reach Infra could fill the disk.
#[tokio::test]
async fn container_a_flood_keeps_ten_entries() -> TestResult {
    let infra = Infra::start("flood").await?;
    let (own, pool) = (infra.url.clone(), &infra.database.pool);
    let count = async |code: &str| -> TestResult<Vec<String>> {
        let has_code = |one: &String| one.contains(&format!(" refused {code}"));
        Ok(entries(&infra)
            .await?
            .into_iter()
            .filter(has_code)
            .collect())
    };

    // At the same time, so that parallel requests cannot go around the limit.
    let mut requests = JoinSet::new();
    for _ in 0..FLOOD {
        let mut browser = infra.browser();
        requests.spawn(async move {
            let answer = browser.send("DELETE", CURRENT, &[EVIL]).await;
            answer.map_err(|error| error.to_string())
        });
    }
    while let Some(answer) = requests.join_next().await {
        assert_eq!(refusal(&answer??), refused(403, "wrong_origin"));
    }
    // The limit is for a code, so the same code of another operation gets no entry either.
    let other_action = infra.browser().send("POST", SESSIONS, &[EVIL]).await?;
    assert_eq!(refusal(&other_action), refused(403, "wrong_origin"));
    let mut kept = count("wrong_origin").await?;
    kept.sort_unstable();
    let mut expected = vec![entry("sign_out", "wrong_origin"); LIMIT];
    expected[LIMIT - 1] += " limit_reached";
    assert_eq!(kept, expected, "only one entry says that more can follow");

    // One after the other, so the tenth entry is also the last one. Another code has its own limit.
    for _ in 0..FLOOD {
        let no_password = infra.browser().sign_in(&wrong_password()).await?;
        assert_eq!(refusal(&no_password), refused(401, "sign_in_refused"));
    }
    let mut expected = vec![entry("sign_in", "sign_in_refused"); LIMIT];
    expected[LIMIT - 1] += " limit_reached";
    assert_eq!(count("sign_in_refused").await?, expected);

    // A wrong password that counts as an attempt always has its entry. The count limits these.
    let password = infra.set_password()?;
    for attempt in 1..=FLOOD {
        let wrong = infra.browser().sign_in(&wrong_password()).await?;
        assert_eq!(refusal(&wrong), refused(401, "sign_in_refused"));
        let kept = count("sign_in_refused").await?.len();
        assert_eq!(kept, LIMIT + attempt, "attempt {attempt}");
        infra.database.change(END_BLOCK).await?;
    }

    // A refusal takes its place before the write. So ten writes that fail also use the ten places.
    for statement in [REFUSAL, ENTRY_FAILS.plant] {
        sqlx::raw_sql(statement).execute(pool).await?;
    }
    for request in 0..=LIMIT {
        if request == LIMIT {
            sqlx::raw_sql(ENTRY_FAILS.remove).execute(pool).await?;
        }
        let no_session = infra.browser().send("DELETE", CURRENT, &[&own]).await?;
        assert_eq!(refusal(&no_session), refused(401, "signed_out"));
    }
    assert_eq!(count("signed_out").await?, [""; 0]);

    let browser = signed_in_browser(&infra, &password).await?;
    let secrets = secrets(&[&password], &[&browser]);
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// Sends a wrong password and closes the connection directly after it, without a wait for the answer.
async fn try_and_leave(infra: &Infra) -> TestResult {
    let address = infra.url.trim_start_matches("http://");
    let body = json!({ "password": wrong_password() }).to_string();
    let head = format!(
        "Host: {address}\r\nOrigin: {}\r\nContent-Type: {JSON}",
        infra.url
    );
    let length = body.len();
    let request =
        format!("POST {SESSIONS} HTTP/1.1\r\n{head}\r\nContent-Length: {length}\r\n\r\n{body}");
    let mut stream = TcpStream::connect(address).await?;
    Ok(stream.write_all(request.as_bytes()).await?)
}

/// A browser that leaves before the answer must not hide the attempt that Infra counted.
#[tokio::test]
async fn container_a_closed_connection_hides_nothing() -> TestResult {
    let infra = Infra::start("closed_connection").await?;
    let password = infra.set_password()?;
    try_and_leave(&infra).await?;

    let begin = Instant::now();
    let kept = loop {
        let kept = entries(&infra).await?;
        if kept.len() > 2 || begin.elapsed() > Duration::from_secs(10) {
            break kept;
        }
        sleep(Duration::from_millis(50)).await;
    };
    let expected = [
        IDENTITY_CREATED.to_owned(),
        PASSWORD_SET.to_owned(),
        entry("sign_in", "sign_in_refused"),
    ];
    assert_eq!(kept, expected);
    assert_eq!(infra.database.number(FAILURES).await?, 1);
    infra.stop_without_a_secret_in_the_log(&[password]).await
}

/// No connection is open any more, so the Server must wait for the attempt itself before it stops.
#[tokio::test]
async fn container_a_stop_waits_for_the_entry_of_a_closed_connection() -> TestResult {
    let mut infra = Infra::start("stop_waits").await?;
    let password = infra.set_password()?;
    try_and_leave(&infra).await?;
    let begin = Instant::now();
    // From the count to the entry, the Server checks the password.
    while infra.database.number(FAILURES).await? == 0 {
        assert!(begin.elapsed() < Duration::from_secs(10), "no attempt");
        sleep(Duration::from_millis(5)).await;
    }
    let log = infra.stop_program()?;
    let expected = [
        IDENTITY_CREATED.to_owned(),
        PASSWORD_SET.to_owned(),
        entry("sign_in", "sign_in_refused"),
    ];
    assert_eq!(entries(&infra).await?, expected);
    assert_no_secret(&log, &[password], &infra.master_key)?;
    guard::check(&infra.database.pool).await?;
    infra.database.remove().await
}
