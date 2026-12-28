//! The Agent port: its own TLS, the limits of each connection, and the one decision about each request.

mod client_check;
mod places;
mod request;

use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::serve::Listener;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use infra_protocol::{
    AGENT_REQUEST_LIMIT, AgentRequest, HOLD, JOIN_LIMIT, JOIN_PATH, JoinRequest, RENEWAL_PATH,
    WORK_PATH, WorkAnswer,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::server::NoServerSessionStorage;
use rustls::version::TLS13;
use serde_json::json;
use sqlx::PgPool;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, sleep, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_util::either::Either;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;
use uuid::Uuid;

use crate::history::{Action, Limit, Person, Reason, Refusal, record_refusal};
use crate::machines::{self, ClientCertificate, OpenAuthority};
use client_check::ClientCheck;
use places::{Place, Places};
use request::{path_of, read_body};

/// From the accept to the last byte, without a certificate. Each handshake ends in this time too.
const CONNECTION_LIMIT: Duration = Duration::from_secs(10);
/// The same with a certificate. It is longer than `HOLD`.
const AGENT_CONNECTION_LIMIT: Duration = Duration::from_secs(80);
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

/// Set by a join. Its connection keeps it until the answer is written.
type JoinRuns = Arc<OnceLock<TaskTrackerToken>>;

#[derive(Clone)]
pub struct AgentPort {
    pool: PgPool,
    authority: Arc<OpenAuthority>,
    acceptor: TlsAcceptor,
    limit: Limit,
    places: Places,
    /// Has each join that still runs and each answer to one, so that the program can wait for them before it ends.
    changes: TaskTracker,
}

impl AgentPort {
    /// Makes the certificate of the Server, a new one at each start.
    pub fn new(
        pool: PgPool,
        authority: OpenAuthority,
        changes: TaskTracker,
    ) -> Result<Self, Error> {
        let identity = authority.server_identity().map_err(Error::Authority)?;
        let provider = Arc::new(default_provider());
        let check = ClientCheck::new(authority.certificate(), provider.clone());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(Error::Tls)?
            .with_client_cert_verifier(Arc::new(check.map_err(Error::Tls)?))
            .with_single_cert(identity.chain, identity.key)
            .map_err(Error::Tls)?;
        // NOTE: a session that continues skips the check of the certificate.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Self {
            pool,
            authority: Arc::new(authority),
            acceptor: TlsAcceptor::from(Arc::new(config)),
            limit: Limit::default(),
            places: Places::default(),
            changes,
        })
    }

    /// Accepts connections until the caller drops this. A connection never delays the end of the program, only a join does.
    pub async fn serve<L>(self, mut listener: L) -> Infallible
    where
        L: Listener<Io: AsyncRead + AsyncWrite + Unpin + Send + 'static>,
    {
        loop {
            // Nobody closes the places, so this always gives one.
            let Ok(place) = self.places.open.clone().acquire_owned().await else {
                continue;
            };
            let (stream, _) = Listener::accept(&mut listener).await;
            tokio::spawn(self.clone().answer(stream, Arc::new(place)));
        }
    }

    /// Without an answer in time, the connection closes. Nobody knows who a client without a certificate is, so no log
    /// has it.
    async fn answer(self, stream: impl AsyncRead + AsyncWrite + Unpin, place: Place) {
        let begin = Instant::now();
        let handshake = timeout_at(begin + CONNECTION_LIMIT, self.acceptor.accept(stream));
        let Ok(Ok(stream)) = handshake.await else {
            return;
        };
        let chain = stream.get_ref().1.peer_certificates();
        let Some(shown) = chain.and_then(|chain| chain.first()) else {
            let answers = self.serve_connection(stream, None, place);
            let _ = timeout_at(begin + CONNECTION_LIMIT, answers).await;
            return;
        };
        let Some(shown) = ClientCertificate::read(shown) else {
            return;
        };
        // Agents that wait for work must not take the places of new Machines.
        drop(place);
        let Some(place) = self.places.of_agent(shown.name) else {
            return;
        };
        let answers = self.serve_connection(stream, Some(&shown), place);
        let _ = timeout_at(begin + AGENT_CONNECTION_LIMIT, answers).await;
    }

    async fn serve_connection(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin,
        shown: Option<&ClientCertificate>,
        place: Place,
    ) {
        let join_runs = JoinRuns::default();
        let service = service_fn(|request: Request<_>| {
            let answer = self.respond(request.map(Body::new), shown, &place, &join_runs);
            async { Ok::<_, Infallible>(answer.await) }
        });
        // An error here is a client that left or sent no HTTP.
        // NOTE: without `half_close`, hyper gives no answer to a client that only ended its own side. With it, the request
        // of an Agent that left would keep its place for the whole `HOLD`.
        let _ = http1::Builder::new()
            .half_close(shown.is_none())
            .keep_alive(false)
            .max_buf_size(BUFFER)
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    /// The one place that decides about each request, before anything reads its body.
    /// NOTE: a join starts here and not at the first `await`, which never comes when the client left with its request.
    /// Else somebody who tries a proof and leaves at once has no entry in the History.
    fn respond(
        &self,
        request: Request<Body>,
        shown: Option<&ClientCertificate>,
        place: &Place,
        join_runs: &JoinRuns,
    ) -> impl Future<Output = Response> {
        if path_of(&request) != JOIN_PATH {
            let answer = self.respond_to_agent(request, shown);
            return Either::Left(async {
                answer.await.unwrap_or_else(IntoResponse::into_response)
            });
        }
        let join = self.clone().join(request, place.clone(), join_runs.clone());
        let join = tokio::spawn(join);
        // Only a panic or the end of the program gives no answer.
        Either::Right(async {
            join.await.unwrap_or_else(|_| {
                machines::Error::Database("the join did not end".to_owned()).into_response()
            })
        })
    }

    async fn respond_to_agent(
        &self,
        request: Request<Body>,
        shown: Option<&ClientCertificate>,
    ) -> Result<Response, machines::Error> {
        let Some(shown) = shown else {
            return Ok(refuse(
                StatusCode::UNAUTHORIZED,
                "certificate_required",
                "This request needs the certificate of an Agent.",
            ));
        };
        let machine = machines::identify(&self.pool, shown).await?;
        match path_of(&request) {
            RENEWAL_PATH => self.renew(request, shown, machine).await,
            _ if shown.has_ended() => Err(machines::Error::CertificateExpired),
            WORK_PATH => self.hold(request, shown).await,
            _ => Ok(refuse(
                StatusCode::NOT_FOUND,
                "not_found",
                "The Agent port has no such address.",
            )),
        }
    }

    async fn renew(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
        machine: Uuid,
    ) -> Result<Response, machines::Error> {
        let _: AgentRequest = read_body(request, AGENT_REQUEST_LIMIT).await?;
        let answer = machines::renew(&self.authority, machine, shown)?;
        Ok(Json(answer).into_response())
    }

    /// No work exists yet, so each request waits for the whole time.
    async fn hold(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
    ) -> Result<Response, machines::Error> {
        let _: AgentRequest = read_body(request, AGENT_REQUEST_LIMIT).await?;
        sleep(HOLD).await;
        // The identity can have changed since the request came.
        machines::identify(&self.pool, shown).await?;
        let answer = WorkAnswer {
            operation: None,
            is_renewal_due: shown.is_renewal_due(),
        };
        Ok(Json(answer).into_response())
    }

    async fn join(self, request: Request<Body>, _place: Place, join_runs: JoinRuns) -> Response {
        let request: JoinRequest = match read_body(request, JOIN_LIMIT).await {
            Ok(request) => request,
            Err(error) => return error.into_response(),
        };
        // Only from here on, because a stop does not wait for the rest of a body.
        let _runs = self.changes.token();
        join_runs.get_or_init(|| self.changes.token());
        // The connection alone keeps it for the answer.
        drop(join_runs);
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

/// The error shape of the API, so that each answer of the Server has one shape.
fn refuse(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({"error": {"code": code, "message": message, "details": {}}});
    (status, Json(body)).into_response()
}

#[cfg(test)]
mod tests;
