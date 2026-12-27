//! The access check with planted operations and sessions, also for a permission that no real operation needs yet.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::Extension;
use axum::routing::get;

use super::super::operations::{self, Access, Operation};
use super::*;
use crate::access::{Permission, Role, Session};
use crate::history::Scope;

const PATH: &str = "/api/v1/planted";
/// An operation that needs the scope of the person.
const LIST: &str = "/api/v1/planted-list";

/// How many times the planted operation ran, and how many times somebody asked for the session.
#[derive(Clone, Default)]
struct Calls {
    operation: Arc<AtomicUsize>,
    session: Arc<AtomicUsize>,
}

impl Calls {
    fn count(&self) -> (usize, usize) {
        let read = |number: &AtomicUsize| number.load(Ordering::SeqCst);
        (read(&self.operation), read(&self.session))
    }
}

/// The real API with a planted operation at `PATH` and the session of `session`. `None` is a person without one.
async fn call(
    operations: Vec<Operation>,
    session: Option<(Vec<Role>, bool)>,
    method: Method,
    calls: &Calls,
) -> Response {
    let pool = PgPool::connect_lazy("postgres://infra@127.0.0.1:1/infra").unwrap();
    let ran = calls.operation.clone();
    let operation = async move || {
        ran.fetch_add(1, Ordering::SeqCst);
        "data"
    };
    let asked = calls.session.clone();
    let find_session = move |_| {
        asked.fetch_add(1, Ordering::SeqCst);
        let session = session.clone();
        let session = session.map(|(roles, is_recent)| Session::planted(roles, is_recent));
        async move { session.ok_or(access::Error::SignedOut) }
    };
    let planted = access::api_routes()
        .route("/planted", get(operation.clone()).post(operation))
        .route("/planted-list", get(async |_: Extension<Scope>| "Machines"));
    let origin = HeaderValue::from_static(INFRA);
    let operations = Vec::leak(operations);
    let api = api(
        planted,
        operations,
        find_session,
        async |_| {},
        pool,
        origin,
        TaskTracker::new(),
    );
    // Each test asks for the first of its operations.
    let path = operations.first().map_or(PATH, |row| row.path);
    let path = if path == LIST { LIST } else { PATH };
    let request = api_request(method, path, &[INFRA], None);
    api.oneshot(request).await.unwrap()
}

fn administrator(is_recent: bool) -> Option<(Vec<Role>, bool)> {
    Some((vec![Role::Administrator], is_recent))
}

async fn assert_closed(
    access: Access,
    session: Option<(Vec<Role>, bool)>,
    (status, code): (u16, &str),
) {
    let calls = Calls::default();
    let operations = || vec![operations::read(PATH, access)];
    let answer = call(operations(), session.clone(), Method::GET, &calls).await;
    assert_eq!(refusal(answer).await, refused(status, code), "{access:?}");
    // The router answers HEAD with the same operation, so it needs the same access.
    let head = call(operations(), session, Method::HEAD, &calls).await;
    assert_eq!(head.status().as_u16(), status, "HEAD {access:?}");
    assert_eq!(calls.count().0, 0, "the operation ran: {access:?}");
}

async fn assert_open(access: Access, session: Option<(Vec<Role>, bool)>) {
    let calls = Calls::default();
    let answer = call(
        vec![operations::read(PATH, access)],
        session,
        Method::GET,
        &calls,
    )
    .await;
    let expected = (StatusCode::OK, "data".to_owned());
    assert_eq!(read(answer).await, expected, "{access:?}");
    assert_eq!(calls.count().0, 1);
}

#[tokio::test]
async fn each_permission_closes_an_operation_to_everybody_without_it() {
    let permissions: &[Permission] = Role::Administrator.permissions();
    assert_eq!(permissions.len(), 12);
    for &permission in permissions {
        let access = Access::SignedIn {
            permission: Some(permission),
            limited_to_machines: false,
            needs_recent_sign_in: false,
        };
        assert_closed(access, None, (401, "signed_out")).await;
        assert_closed(access, Some((vec![], true)), (403, "forbidden")).await;
        assert_open(access, administrator(false)).await;
    }
}

#[tokio::test]
async fn an_old_sign_in_is_refused_after_the_permission() {
    for permission in [None, Some(Permission::ManageSettings)] {
        let access = Access::SignedIn {
            permission,
            limited_to_machines: false,
            needs_recent_sign_in: true,
        };
        assert_closed(access, None, (401, "signed_out")).await;
        assert_closed(access, administrator(false), (403, "sign_in_too_old")).await;
        assert_open(access, administrator(true)).await;
    }
    let both = Access::SignedIn {
        permission: Some(Permission::Update),
        limited_to_machines: false,
        needs_recent_sign_in: true,
    };
    assert_closed(both, Some((vec![], false)), (403, "forbidden")).await;
}

#[tokio::test]
async fn a_public_operation_asks_for_no_session() {
    let calls = Calls::default();
    let operations = vec![operations::read(PATH, Access::Public)];
    let answer = call(operations, None, Method::GET, &calls).await;
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(calls.count(), (1, 0));
}

#[tokio::test]
async fn a_route_without_a_row_is_closed_to_the_administrator_too() {
    let other = "/api/v1/planted/more";
    for (operations, method) in [
        (vec![], Method::GET),
        (vec![operations::read(other, Access::Public)], Method::GET),
        // The row of GET opens no other method of the same address.
        (vec![operations::read(PATH, Access::Public)], Method::POST),
    ] {
        let calls = Calls::default();
        let answer = call(operations, administrator(true), method, &calls).await;
        assert_eq!(refusal(answer).await, refused(404, "not_found"));
        assert_eq!(calls.count(), (0, 0));
    }
}

/// Without its scope, an operation for the Machines of a person does not run and gives no data.
#[tokio::test]
async fn an_operation_gets_a_scope_only_when_its_row_limits_it() {
    for (limited_to_machines, expected) in [
        (true, (StatusCode::OK, "Machines")),
        (false, (StatusCode::INTERNAL_SERVER_ERROR, "")),
    ] {
        let access = Access::SignedIn {
            permission: Some(Permission::View),
            limited_to_machines,
            needs_recent_sign_in: false,
        };
        let operations = vec![operations::read(LIST, access)];
        let calls = Calls::default();
        let (status, body) =
            read(call(operations, administrator(false), Method::GET, &calls).await).await;
        assert_eq!(status, expected.0);
        assert_eq!(body.contains("Machines"), !expected.1.is_empty(), "{body}");
    }
}

/// Each file of `folder` that has `word`, with its path below `server/src`.
fn files_with(folder: &Path, word: &str, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_with(&path, word, found);
        } else if std::fs::read_to_string(&path).unwrap().contains(word) {
            let source = path.strip_prefix(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
            found.push(source.unwrap().to_str().unwrap().to_owned());
        }
    }
}

/// A module that makes a scope itself could show each Machine to everybody.
#[test]
fn only_access_makes_a_scope() {
    // Not written as one word, because this file is one of the files.
    let constructor = ["all", "machines"].join("_");
    let mut found = Vec::new();
    let sources = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
    files_with(sources, &constructor, &mut found);
    found.sort_unstable();
    assert_eq!(found, ["access/sessions.rs", "history/scope.rs"]);
}
