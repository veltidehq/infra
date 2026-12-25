//! The access of each operation, and the check before the operation runs.

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, Method};
use axum::middleware::{self, Next};
use axum::response::Response;
use sqlx::PgPool;

use super::Error;
use crate::access::{self, Permission, Session};

#[derive(Clone, Copy, Debug)]
pub enum Access {
    /// Everybody, without a session.
    Public,
    SignedIn {
        /// `None` when each valid session is enough.
        permission: Option<Permission>,
        needs_recent_sign_in: bool,
    },
}

pub struct Operation {
    pub method: Method,
    /// The whole template of the address, as `api/openapi.yaml` has it.
    pub path: &'static str,
    pub access: Access,
}

const fn operation(method: Method, path: &'static str, access: Access) -> Operation {
    Operation {
        method,
        path,
        access,
    }
}

const SIGNED_IN: Access = Access::SignedIn {
    permission: None,
    needs_recent_sign_in: false,
};

/// Each operation of `api/openapi.yaml` with the same access. A test compares the two.
/// NOTE: a route without a row here answers `not_found` to everybody.
pub static OPERATIONS: [Operation; 4] = [
    operation(Method::GET, "/api/v1/sign-in-methods", Access::Public),
    operation(Method::POST, "/api/v1/sessions", Access::Public),
    operation(Method::GET, "/api/v1/sessions/current", SIGNED_IN),
    operation(Method::DELETE, "/api/v1/sessions/current", SIGNED_IN),
];

/// Lets a request pass only when its row in `operations` permits it. Asks for a session only when the row needs one.
/// `find_session` is `access::find_session`; only a test without a database gives another one.
pub fn close<F, S>(
    v1: Router<PgPool>,
    operations: &'static [Operation],
    find_session: F,
) -> Router<PgPool>
where
    F: Fn(HeaderMap) -> S + Clone + Send + Sync + 'static,
    S: Future<Output = Result<Session, access::Error>> + Send,
{
    let check = move |mut request: Request, next: Next| {
        let find_session = find_session.clone();
        async move {
            if let Access::SignedIn {
                permission,
                needs_recent_sign_in,
            } = access_of(operations, &request)?
            {
                let session = find_session(request.headers().clone()).await?;
                if permission.is_some_and(|permission| !session.permits(permission)) {
                    return Err(Error::Forbidden);
                }
                if needs_recent_sign_in && !session.is_recent() {
                    return Err(Error::SignInTooOld);
                }
                request.extensions_mut().insert(session);
            }
            Ok::<Response, Error>(next.run(request).await)
        }
    };
    v1.route_layer(middleware::from_fn(check))
}

fn access_of(operations: &[Operation], request: &Request) -> Result<Access, Error> {
    // The router answers HEAD with the operation of GET.
    let method = match request.method() {
        &Method::HEAD => &Method::GET,
        method => method,
    };
    let path = request.extensions().get::<MatchedPath>();
    let path = path.map(MatchedPath::as_str).ok_or(Error::NotFound)?;
    let is_same = |one: &&Operation| one.method == *method && one.path == path;
    let row = operations.iter().find(is_same);
    row.map(|row| row.access).ok_or(Error::NotFound)
}
