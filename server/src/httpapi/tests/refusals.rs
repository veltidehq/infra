//! What Infra gives to the History for a refused request, with planted operations and sessions and without a database.

use std::sync::{Arc, Mutex};

use axum::routing::post;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::sleep;

use super::super::operations::{self, Access};
use super::*;
use crate::access::{Permission, Role};
use crate::history::{Action, Limit, record_refusal};

const PATH: &str = "/api/v1/planted";
/// The action of the planted change. No other operation has it, so it surely comes from the row.
const ACTION: Action = Action::PasswordSet;
const SIGNED_IN: Access = needs(None, false);

const fn needs(permission: Option<Permission>, needs_recent_sign_in: bool) -> Access {
    Access::SignedIn {
        permission,
        limited_to_machines: false,
        needs_recent_sign_in,
    }
}

type Kept = Arc<Mutex<Vec<Refusal>>>;

/// The real API with a planted read and a planted change at `PATH`, whose handler gives `planted`.
fn planted_api<H, T>(
    access: Access,
    session: Option<(Vec<Role>, bool)>,
    planted: H,
) -> (Router, Kept)
where
    H: axum::handler::Handler<T, PgPool>,
    T: 'static,
{
    planted_api_with(TaskTracker::new(), access, session, planted)
}

/// The same with the tracker of the changes, which the program waits for before it ends.
fn planted_api_with<H, T>(
    changes: TaskTracker,
    access: Access,
    session: Option<(Vec<Role>, bool)>,
    planted: H,
) -> (Router, Kept)
where
    H: axum::handler::Handler<T, PgPool>,
    T: 'static,
{
    let kept = Kept::default();
    let writer = kept.clone();
    // The entry comes one turn later, so an answer that does not wait for it comes first and fails the test.
    let record = move |refusal| {
        let writer = writer.clone();
        async move {
            tokio::task::yield_now().await;
            writer.lock().unwrap().push(refusal);
        }
    };
    let find_session = move |_| {
        let session = session.clone();
        let session = session.map(|(roles, is_recent)| Session::planted(roles, is_recent));
        async move { session.ok_or(access::Error::SignedOut) }
    };
    let rows = vec![
        operations::read(PATH, access),
        operations::change(Method::POST, PATH, access, ACTION),
    ];
    let v1 = Router::new().route("/planted", post(planted.clone()).get(planted));
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let origin = HeaderValue::from_static(INFRA);
    let api = api(
        v1,
        Vec::leak(rows),
        find_session,
        record,
        pool,
        origin,
        changes,
    );
    (api, kept)
}

fn administrator(is_recent: bool) -> Option<(Vec<Role>, bool)> {
    Some((vec![Role::Administrator], is_recent))
}

fn of(person: Person, code: &'static str, is_limited: bool) -> Vec<Refusal> {
    let action = ACTION;
    vec![Refusal {
        action,
        person,
        code,
        is_limited,
    }]
}

#[tokio::test]
async fn a_refused_change_names_its_action_and_its_person() {
    let person = Person::LocalAccount;
    let nobody = Person::NotSignedIn;
    let update = Some(Permission::Update);
    for (access, session, origin, status, expected) in [
        (
            needs(update, false),
            Some((vec![], true)),
            INFRA,
            403,
            of(person, "forbidden", false),
        ),
        (
            needs(update, true),
            administrator(false),
            INFRA,
            403,
            of(person, "sign_in_too_old", false),
        ),
        (SIGNED_IN, None, INFRA, 401, of(nobody, "signed_out", true)),
        // The origin comes before the session, so nobody knows the person.
        (
            SIGNED_IN,
            administrator(true),
            "https://evil.example",
            403,
            of(nobody, "wrong_origin", true),
        ),
        (SIGNED_IN, administrator(true), INFRA, 200, vec![]),
    ] {
        let (api, kept) = planted_api(access, session, async || "data");
        let request = |method| api_request(method, PATH, &[origin], None);
        // A read writes nothing, also when it is refused.
        for method in [Method::GET, Method::HEAD] {
            api.clone().oneshot(request(method)).await.unwrap();
            assert_eq!(*kept.lock().unwrap(), []);
        }
        let answer = api.oneshot(request(Method::POST)).await.unwrap();
        assert_eq!(answer.status().as_u16(), status, "{expected:?}");
        assert_eq!(*kept.lock().unwrap(), expected);
    }
}

/// An operation of a later story can refuse in its own way. The status decides, and not a list of errors.
#[tokio::test]
async fn a_refusal_without_a_code_gets_an_entry_and_a_warning() {
    for status in [401, 403, 429, 400, 404, 405, 503, 200] {
        let status = StatusCode::from_u16(status).unwrap();
        let is_refusal = [401, 403, 429].contains(&status.as_u16());
        for (access, session, person, is_limited) in [
            (SIGNED_IN, administrator(true), Person::LocalAccount, false),
            (Access::Public, None, Person::NotSignedIn, true),
        ] {
            let (api, kept) = planted_api(access, session, async move || status);
            let request = api_request(Method::POST, PATH, &[INFRA], None);
            let log = log::Log::default();
            let answer = {
                let _guard = log.follow();
                api.oneshot(request).await.unwrap()
            };
            assert_eq!(answer.status(), status);
            let expected = if is_refusal {
                // The word of the contract, and not the constant of the product.
                of(person, "unknown", is_limited)
            } else {
                vec![]
            };
            assert_eq!(*kept.lock().unwrap(), expected, "{status}");
            let has_warning = log.text().contains("a refusal has no code for the History");
            assert_eq!(has_warning, is_refusal, "{status}");
        }
    }
}

/// The count already limits a wrong password, so the limit of the History must not hide one.
#[tokio::test]
async fn only_a_counted_attempt_needs_no_place_in_the_limit() {
    use access::Error::{NoPassword, SignInRefused, TooManyAttempts};
    let nobody = Person::NotSignedIn;
    let refuse = async |error: fn() -> access::Error| {
        let (api, kept) = planted_api(Access::Public, None, async move || error());
        let request = api_request(Method::POST, PATH, &[INFRA], None);
        api.oneshot(request).await.unwrap();
        kept.lock().unwrap().clone()
    };
    assert_eq!(
        refuse(|| SignInRefused).await,
        of(nobody, "sign_in_refused", false)
    );
    assert_eq!(
        refuse(|| NoPassword).await,
        of(nobody, "sign_in_refused", true)
    );
    let blocked = refuse(|| TooManyAttempts { seconds: 1 }).await;
    assert_eq!(blocked, of(nobody, "too_many_attempts", true));
}

#[tokio::test]
async fn a_change_ends_and_is_recorded_when_the_browser_leaves() {
    let (begins, goes_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (in_handler, wait) = (begins.clone(), goes_on.clone());
    let slow = async move || {
        in_handler.notify_one();
        wait.notified().await;
        access::Error::SignInRefused
    };
    let changes = TaskTracker::new();
    let (api, kept) = planted_api_with(changes.clone(), Access::Public, None, slow);
    let request = api_request(Method::POST, PATH, &[INFRA], None);
    tokio::select! {
        _ = api.oneshot(request) => panic!("the operation did not wait"),
        () = begins.notified() => {}
    }
    // The server dropped the request here, as it does when the connection closes.
    assert_eq!(*kept.lock().unwrap(), []);
    changes.close();
    assert_eq!(changes.len(), 1, "the program would not wait for it");
    goes_on.notify_one();
    changes.wait().await;
    let expected = of(Person::NotSignedIn, "sign_in_refused", false);
    assert_eq!(*kept.lock().unwrap(), expected);
}

/// The change has a task of its own. Its panic must not look like a database that is away.
#[tokio::test]
async fn a_change_that_panics_gives_no_answer_and_no_entry() {
    let fail = async || -> StatusCode { panic!("planted") };
    let (api, kept) = planted_api(Access::Public, None, fail);
    let request = api_request(Method::POST, PATH, &[INFRA], None);
    let ended = tokio::spawn(api.oneshot(request)).await;
    assert!(ended.is_err_and(|error| error.is_panic()));
    assert_eq!(*kept.lock().unwrap(), []);
}

/// The Server finds the change and the end of its connection together. Three times, because the end can come a turn later.
#[tokio::test]
async fn a_change_is_recorded_when_the_connection_ends_directly_after_the_request() {
    let refused = async || access::Error::SignInRefused;
    let (api, kept) = planted_api(Access::Public, None, refused);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(axum::serve(Connections(listener), api).into_future());
    let head = format!("{PATH} HTTP/1.1\r\nHost: {address}\r\nOrigin: {INFRA}\r\n");
    for connection in 1..=3 {
        let mut client = TcpStream::connect(address).await.unwrap();
        // NOTE: a read first, because the Server sees the end of a new connection too late for this test.
        let read = format!("GET {head}\r\n");
        client.write_all(read.as_bytes()).await.unwrap();
        assert!(client.read(&mut [0; 4096]).await.unwrap() > 0);
        assert_eq!(*kept.lock().unwrap(), []);
        let change = format!("POST {head}Content-Length: 0\r\n\r\n");
        client.write_all(change.as_bytes()).await.unwrap();
        drop(client);

        let is_kept = async {
            while kept.lock().unwrap().is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
        };
        let in_time = timeout(Duration::from_secs(10), is_kept).await;
        assert!(in_time.is_ok(), "the Server dropped change {connection}");
        let recorded = std::mem::take(&mut *kept.lock().unwrap());
        let expected = of(Person::NotSignedIn, "sign_in_refused", false);
        assert_eq!(recorded, expected);
    }
    server.abort();
}

/// The database is away, so each refusal that got a place in the limit gives one warning in place of its entry.
#[tokio::test(start_paused = true)]
async fn one_limit_is_for_all_requests_of_the_server() {
    let log = log::Log::default();
    let _guard = log.follow();
    let server = server(Path::new("no-web-interface"), 1);
    for _ in 0..12 {
        let request = api_request(Method::DELETE, CURRENT, &["https://evil.example"], None);
        let answer = server.clone().oneshot(request).await.unwrap();
        assert_eq!(refusal(answer).await, refused(403, "wrong_origin"));
    }
    // The limit is for a code, so the same code of another operation gets no entry either.
    let request = api_request(Method::POST, SESSIONS, &["https://evil.example"], None);
    let answer = server.clone().oneshot(request).await.unwrap();
    assert_eq!(refusal(answer).await, refused(403, "wrong_origin"));
    let log = log.text();
    let is_warning = |line: &&str| line.contains("a refusal has no History entry");
    let warnings: Vec<_> = log.lines().filter(is_warning).collect();
    assert_eq!(warnings.len(), 10, "{warnings:?}");
    let named = r#"action="sign_out" code="wrong_origin""#;
    assert!(
        warnings.iter().all(|line| line.contains(named)),
        "{warnings:?}"
    );
}

/// The database is away, so each refusal that is not hidden gives one warning. The limit has ten places.
#[tokio::test(start_paused = true)]
async fn a_counted_attempt_takes_no_place_in_the_limit() {
    let log = log::Log::default();
    let _guard = log.follow();
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let limit = Limit::default();
    let warnings = || log.text().matches("a refusal has no History entry").count();
    for (is_limited, expected) in [(false, 12), (true, 12 + 10)] {
        for _ in 0..12 {
            let refusals = of(Person::NotSignedIn, "sign_in_refused", is_limited);
            record_refusal(pool.clone(), limit.clone(), refusals[0]).await;
        }
        assert_eq!(warnings(), expected, "limited: {is_limited}");
    }
}

/// Nothing can change there, so the refusal is not a change that somebody tried.
#[tokio::test]
async fn a_refusal_for_an_address_that_is_no_operation_has_no_entry() {
    let (api, kept) = planted_api(SIGNED_IN, administrator(true), async || "data");
    let request = |path| api_request(Method::POST, path, &["https://evil.example"], None);
    let answer = api.clone().oneshot(request("/api/v1/other")).await.unwrap();
    assert_eq!(refusal(answer).await, refused(403, "wrong_origin"));
    assert_eq!(*kept.lock().unwrap(), []);
    // The same request to the address of a change has an entry, so the test can see one.
    api.oneshot(request(PATH)).await.unwrap();
    let expected = of(Person::NotSignedIn, "wrong_origin", true);
    assert_eq!(*kept.lock().unwrap(), expected);
}
