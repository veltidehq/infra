//! The access of each operation, and the check before the operation runs.

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, Method};
use axum::middleware::{self, Next};
use axum::response::Response;
use sqlx::PgPool;

use super::Error;
use crate::access::{self, Permission, Session};
use crate::history::Action;

#[derive(Clone, Copy, Debug)]
pub enum Access {
    /// Everybody, without a session.
    Public,
    SignedIn {
        /// `None` when each valid session is enough.
        permission: Option<Permission>,
        /// The operation gets the `Scope` of the person, and it reaches only these Machines (AD-17).
        limited_to_machines: bool,
        needs_recent_sign_in: bool,
    },
}

/// NOTE: a change cannot be declared without the action of its History entry.
pub enum Effect {
    /// A GET, which changes nothing.
    Read,
    Change(Method, Action),
}

pub struct Operation {
    pub effect: Effect,
    /// The whole template of the address, as `api/openapi.yaml` has it.
    pub path: &'static str,
    pub access: Access,
}

impl Operation {
    pub fn method(&self) -> &Method {
        match &self.effect {
            Effect::Read => &Method::GET,
            Effect::Change(method, _) => method,
        }
    }

    pub fn action(&self) -> Option<Action> {
        match self.effect {
            Effect::Read => None,
            Effect::Change(_, action) => Some(action),
        }
    }
}

pub const fn read(path: &'static str, access: Access) -> Operation {
    Operation {
        effect: Effect::Read,
        path,
        access,
    }
}

pub const fn change(
    method: Method,
    path: &'static str,
    access: Access,
    action: Action,
) -> Operation {
    Operation {
        effect: Effect::Change(method, action),
        path,
        access,
    }
}

const SIGNED_IN: Access = Access::SignedIn {
    permission: None,
    limited_to_machines: false,
    needs_recent_sign_in: false,
};
const VIEW: Access = view(false);
const VIEW_MACHINES: Access = view(true);

const fn view(limited_to_machines: bool) -> Access {
    Access::SignedIn {
        permission: Some(Permission::View),
        limited_to_machines,
        needs_recent_sign_in: false,
    }
}

const MANAGE_MACHINES: Access = manage_machines(false);
const CHANGE_MACHINES: Access = manage_machines(true);

const fn manage_machines(needs_recent_sign_in: bool) -> Access {
    Access::SignedIn {
        permission: Some(Permission::ManageMachines),
        limited_to_machines: false,
        needs_recent_sign_in,
    }
}

/// Revoke and Remove, because a stolen key must end at once. Also both answers about a new installation: Yes ends the old key.
const DECIDE_ABOUT_A_MACHINE: Access = Access::SignedIn {
    permission: Some(Permission::ManageMachines),
    limited_to_machines: true,
    needs_recent_sign_in: false,
};

const ACCEPT_RISK: Access = Access::SignedIn {
    permission: Some(Permission::AcceptRisk),
    limited_to_machines: true,
    needs_recent_sign_in: false,
};

const MANAGE_SETTINGS: Access = Access::SignedIn {
    permission: Some(Permission::ManageSettings),
    limited_to_machines: false,
    needs_recent_sign_in: false,
};

/// Each operation of `api/openapi.yaml` with the same access and the same action. A test compares the two.
/// NOTE: a route without a row here answers `not_found` to everybody.
pub static OPERATIONS: [Operation; 30] = [
    read("/api/v1/sign-in-methods", Access::Public),
    change(
        Method::POST,
        "/api/v1/sessions",
        Access::Public,
        Action::SignIn,
    ),
    read("/api/v1/sessions/current", SIGNED_IN),
    change(
        Method::DELETE,
        "/api/v1/sessions/current",
        SIGNED_IN,
        Action::SignOut,
    ),
    read("/api/v1/history-entries", VIEW),
    read("/api/v1/machines", VIEW_MACHINES),
    read("/api/v1/machines/{id}/inventory", VIEW_MACHINES),
    read("/api/v1/machines/{id}/findings", VIEW_MACHINES),
    read("/api/v1/machines/{id}/findings/page", VIEW_MACHINES),
    read("/api/v1/machines/{id}/updates", VIEW_MACHINES),
    read("/api/v1/machines/{id}/updates/findings", VIEW_MACHINES),
    read("/api/v1/findings/summary", VIEW_MACHINES),
    read("/api/v1/findings/by-vulnerability", VIEW_MACHINES),
    read("/api/v1/findings/by-machine", VIEW_MACHINES),
    read("/api/v1/vulnerabilities/{id}", VIEW_MACHINES),
    read("/api/v1/vulnerabilities/{id}/description", VIEW),
    read("/api/v1/vulnerabilities/{id}/machines", VIEW_MACHINES),
    read("/api/v1/vulnerabilities/{id}/changes", VIEW_MACHINES),
    change(
        Method::POST,
        "/api/v1/vulnerabilities/{id}/acceptances",
        ACCEPT_RISK,
        Action::RiskAccepted,
    ),
    change(
        Method::DELETE,
        "/api/v1/vulnerabilities/{id}/acceptances/{acceptance}",
        ACCEPT_RISK,
        Action::RiskEnded,
    ),
    read("/api/v1/settings/accepted-risks", VIEW),
    change(
        Method::PUT,
        "/api/v1/settings/accepted-risks",
        MANAGE_SETTINGS,
        Action::AcceptanceLimitChanged,
    ),
    change(
        Method::DELETE,
        "/api/v1/machines/{id}",
        DECIDE_ABOUT_A_MACHINE,
        Action::MachineRemoved,
    ),
    change(
        Method::DELETE,
        "/api/v1/machines/{id}/identity",
        DECIDE_ABOUT_A_MACHINE,
        Action::AgentRevoked,
    ),
    change(
        Method::POST,
        "/api/v1/machines/{id}/replacement",
        DECIDE_ABOUT_A_MACHINE,
        Action::RecordContinued,
    ),
    change(
        Method::DELETE,
        "/api/v1/machines/{id}/replacement",
        DECIDE_ABOUT_A_MACHINE,
        Action::ReplacementDeclined,
    ),
    read("/api/v1/vulnerability-data", VIEW),
    read("/api/v1/join-proofs", MANAGE_MACHINES),
    change(
        Method::POST,
        "/api/v1/join-proofs",
        CHANGE_MACHINES,
        Action::JoinProofCreated,
    ),
    change(
        Method::DELETE,
        "/api/v1/join-proofs/{id}",
        CHANGE_MACHINES,
        Action::JoinProofWithdrawn,
    ),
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
            let row = operation_of(operations, &request).ok_or(Error::NotFound)?;
            let Access::SignedIn {
                permission,
                limited_to_machines,
                needs_recent_sign_in,
            } = row.access
            else {
                return Ok::<Response, Error>(next.run(request).await);
            };
            let session = find_session(request.headers().clone()).await?;
            let person = session.person();
            if permission.is_some_and(|permission| !session.permits(permission)) {
                return Err(Error::Forbidden(person));
            }
            if needs_recent_sign_in && !session.is_recent() {
                return Err(Error::SignInTooOld(person));
            }
            if limited_to_machines {
                request.extensions_mut().insert(session.scope());
            }
            request.extensions_mut().insert(session);
            // For the entry of the change, because not each module may know a session.
            request.extensions_mut().insert(person);
            let mut answer = next.run(request).await;
            // For the entry of a refusal that the operation itself gives.
            answer.extensions_mut().insert(person);
            Ok(answer)
        }
    };
    v1.route_layer(middleware::from_fn(check))
}

/// The row of the request. `None` for an address or a method that is no operation.
pub fn operation_of(
    operations: &'static [Operation],
    request: &Request,
) -> Option<&'static Operation> {
    // The router answers HEAD with the operation of GET.
    let method = match request.method() {
        &Method::HEAD => &Method::GET,
        method => method,
    };
    let path = request.extensions().get::<MatchedPath>();
    let path = path.map(MatchedPath::as_str)?;
    let is_same = |one: &&Operation| one.method() == method && one.path == path;
    operations.iter().find(is_same)
}
