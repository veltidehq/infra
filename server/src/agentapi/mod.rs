//! The Agent port: its own TLS, the limits of a connection without a valid certificate, and the one request that it answers.

use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::serve::Listener;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use infra_protocol::{JOIN_LIMIT, JOIN_PATH, JoinRequest};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::version::TLS13;
use serde_json::json;
use sqlx::PgPool;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::history::{Action, Limit, Person, Reason, Refusal, record_refusal};
use crate::machines::{self, OpenAuthority};

/// From the accept to the last byte.
const CONNECTION_LIMIT: Duration = Duration::from_secs(10);
/// Together. The next one waits in the queue of the system.
const CONNECTIONS: usize = 100;
/// Of the head of a request, for each connection.
const BUFFER: usize = 16 * 1024;

#[derive(Debug)]
pub enum Error {
    Authority(machines::Error),
    Tls(rustls::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authority(error) => error.fmt(formatter),
            Self::Tls(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone)]
pub struct AgentPort {
    pool: PgPool,
    authority: Arc<OpenAuthority>,
    acceptor: TlsAcceptor,
    limit: Limit,
    /// Has each join that still runs and each answer to one, so that the program can wait for them before it ends.
    changes: TaskTracker,
}

/// Counts for the limit as long as the connection or its join uses it.
type Place = Arc<OwnedSemaphorePermit>;

impl AgentPort {
    /// Makes the certificate of the Server, a new one at each start.
    pub fn new(
        pool: PgPool,
        authority: OpenAuthority,
        changes: TaskTracker,
    ) -> Result<Self, Error> {
        let identity = authority.server_identity().map_err(Error::Authority)?;
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])
            .map_err(Error::Tls)?
            .with_no_client_auth()
            .with_single_cert(identity.chain, identity.key)
            .map_err(Error::Tls)?;
        Ok(Self {
            pool,
            authority: Arc::new(authority),
            acceptor: TlsAcceptor::from(Arc::new(config)),
            limit: Limit::default(),
            changes,
        })
    }

    /// Accepts connections until the caller drops this. A connection never delays the end of the program, only a join does.
    pub async fn serve(self, mut listener: TcpListener) -> Infallible {
        let places = Arc::new(Semaphore::new(CONNECTIONS));
        loop {
            // Nobody closes the places, so this always gives one.
            let Ok(place) = places.clone().acquire_owned().await else {
                continue;
            };
            let (stream, _) = Listener::accept(&mut listener).await;
            let connection = self.clone().answer(stream, Arc::new(place));
            // Without an answer in time, the connection closes. Who it is, nobody knows, so no log has it.
            tokio::spawn(timeout(CONNECTION_LIMIT, connection));
        }
    }

    async fn answer(self, stream: impl AsyncRead + AsyncWrite + Unpin, place: Place) {
        let Ok(stream) = self.acceptor.accept(stream).await else {
            return;
        };
        // Set by a join. It goes away with this connection, so the program also waits for the answer.
        let join_runs = OnceLock::new();
        let service = service_fn(|request| {
            let answer = self.respond(request, &place, &join_runs);
            async { Ok::<_, Infallible>(answer.await) }
        });
        // An error here is a client that left or sent no HTTP.
        // NOTE: without `half_close`, hyper drops a request that comes together with the end of its connection, so
        // somebody who tries a proof and leaves at once has no entry in the History.
        let _ = http1::Builder::new()
            .half_close(true)
            .keep_alive(false)
            .max_buf_size(BUFFER)
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    /// The one place that refuses each request without a valid certificate, before anything reads its body.
    async fn respond(
        &self,
        request: Request<Incoming>,
        place: &Place,
        join_runs: &OnceLock<TaskTrackerToken>,
    ) -> Response {
        let address = request.uri();
        let is_join = request.method() == Method::POST
            && address.path() == JOIN_PATH
            && address.query().is_none();
        if !is_join {
            return certificate_required();
        }
        let body = to_bytes(Body::new(request.into_body()), JOIN_LIMIT).await;
        let Some(request) = body.ok().and_then(|body| read_join(&body)) else {
            return machines::Error::InvalidRequest.into_response();
        };
        join_runs.get_or_init(|| self.changes.token());
        // NOTE: a task of its own, because this future goes away at the end of the time of its connection.
        let join = self.clone().join(request, place.clone());
        let answer = self.changes.spawn(join).await;
        // Only a panic or the end of the program gives no answer.
        answer.unwrap_or_else(|_| {
            machines::Error::Database("the join did not end".to_owned()).into_response()
        })
    }

    async fn join(self, request: JoinRequest, _place: Place) -> Response {
        let joined = machines::join(&self.pool, &self.authority, &request).await;
        let answer = match joined {
            Ok(answer) => return (StatusCode::CREATED, Json(answer)).into_response(),
            Err(error) => error.into_response(),
        };
        let reason = answer.extensions().get::<Reason>();
        if let Some(reason) = reason.filter(|_| answer.status() == StatusCode::FORBIDDEN) {
            let refusal = Refusal {
                action: Action::MachineJoined,
                person: Person::Agent,
                code: reason.code,
                is_limited: true,
            };
            record_refusal(self.pool, self.limit, refusal).await;
        }
        answer
    }
}

/// NOTE: a struct also accepts a list of its values without their names, so only an object gets through.
fn read_join(body: &[u8]) -> Option<JoinRequest> {
    let is_object = body.trim_ascii_start().starts_with(b"{");
    is_object.then(|| serde_json::from_slice(body).ok())?
}

/// The error shape of the API, so that each answer of the Server has one shape.
fn certificate_required() -> Response {
    let body = json!({"error": {
        "code": "certificate_required",
        "message": "This request needs the certificate of an Agent.",
        "details": {},
    }});
    (StatusCode::UNAUTHORIZED, Json(body)).into_response()
}

#[cfg(test)]
mod tests;
