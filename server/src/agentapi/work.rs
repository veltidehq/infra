//! The answers to an Agent that joined: its session, its next work, its report and the renewal of its certificate.

use std::time::Instant;

use axum::Json;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response, Result};
use infra_protocol::{
    AGENT_REQUEST_LIMIT, AgentRequest, HOLD, Operation, RENEWAL_PATH, REPORT_LIMIT, REPORT_PATH,
    Report, ReportAnswer, SESSION_PATH, SessionAnswer, WORK_PATH, WorkAnswer,
};
use serde_json::json;
use tokio::time::sleep;
use uuid::Uuid;

use super::AgentPort;
use super::request::{path_of, read_body};
use crate::history::Reason;
use crate::inventory;
use crate::machines::{self, ClientCertificate, KnownAgent, Numbered};

impl AgentPort {
    pub(super) async fn respond_to_agent(
        &self,
        request: Request<Body>,
        shown: Option<&ClientCertificate>,
    ) -> Result<Response> {
        let arrived = Instant::now();
        let Some(shown) = shown else {
            return Ok(refuse(
                StatusCode::UNAUTHORIZED,
                "certificate_required",
                "This request needs the certificate of an Agent.",
            ));
        };
        let machine = machines::identify(&self.pool, shown).await?;
        match path_of(&request) {
            RENEWAL_PATH => self.renew(request, shown, machine, arrived).await,
            _ if shown.has_ended() => Err(machines::Error::CertificateExpired.into()),
            SESSION_PATH => self.open_session(request, shown, arrived).await,
            WORK_PATH => self.next_work(request, shown, arrived).await,
            REPORT_PATH => self.take_report(request, shown, machine, arrived).await,
            _ => Ok(refuse(
                StatusCode::NOT_FOUND,
                "not_found",
                "The Agent port has no such address.",
            )),
        }
    }

    async fn open_session(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
        arrived: Instant,
    ) -> Result<Response> {
        let request = self.read_request(request, shown, arrived).await?;
        machines::open_session(&self.pool, shown, &request).await?;
        Ok(Json(SessionAnswer {}).into_response())
    }

    async fn renew(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
        machine: Uuid,
        arrived: Instant,
    ) -> Result<Response> {
        let request = self.read_request(request, shown, arrived).await?;
        match machines::admit(&self.pool, shown, &request).await {
            // With this certificate, the Agent cannot open a session before the renewal.
            Err(machines::Error::SessionUnknown) if shown.has_ended() => {}
            admitted => {
                admitted?;
            }
        }
        let answer = machines::renew(&self.authority, machine, shown)?;
        Ok(Json(answer).into_response())
    }

    /// A report is the only work now. Without it, the request waits for the whole time.
    async fn next_work(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
        arrived: Instant,
    ) -> Result<Response> {
        let request = self.read_request(request, shown, arrived).await?;
        let agent = machines::admit(&self.pool, shown, &request).await?;
        let is_report_due = inventory::is_report_due(&self.pool, agent.machine).await?;
        // Somebody can have revoked the Agent, or a second one can be there, so this is the last question before each answer.
        machines::identify_newest(&self.pool, shown, request.session).await?;
        if !is_report_due {
            sleep(HOLD).await;
            machines::identify_newest(&self.pool, shown, request.session).await?;
        }
        let answer = WorkAnswer {
            operation: is_report_due.then_some(Operation::Report),
            is_renewal_due: shown.is_renewal_due(),
        };
        Ok(Json(answer).into_response())
    }

    /// NOTE: the log has the code of a refusal, and never a part of the report.
    async fn take_report(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
        machine: Uuid,
        arrived: Instant,
    ) -> Result<Response> {
        let report = read_body::<Report>(request, REPORT_LIMIT).await;
        let numbered = report.and_then(|report| {
            let request = Numbered::read(&report.session_id, report.request_number, arrived)?;
            Ok((report, request))
        });
        let checked = match numbered {
            Ok((report, request)) => {
                let agent = machines::admit(&self.pool, shown, &request).await?;
                check(report, &agent).map(|report| (report, request, agent.machine))
            }
            Err(error) => {
                // The identity can have changed while the report came.
                machines::identify(&self.pool, shown).await?;
                Err(error)
            }
        };
        let (report, request, machine) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                let refusal = error.into_response();
                let code = refusal.extensions().get::<Reason>().map(|one| one.code);
                tracing::warn!(%machine, code, "Infra refused a report");
                return Ok(refusal);
            }
        };
        let (pool, jobs) = (&self.pool, &self.jobs);
        inventory::save(pool, jobs, machine, shown, &request, &report).await?;
        Ok(Json(ReportAnswer {}).into_response())
    }

    /// Asks nothing about the session: only `machines::admit` and `machines::open_session` do.
    async fn read_request(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
        arrived: Instant,
    ) -> std::result::Result<Numbered, machines::Error> {
        let request = read_body::<AgentRequest>(request, AGENT_REQUEST_LIMIT).await;
        let numbered = request.and_then(|request| {
            Numbered::read(&request.session_id, request.request_number, arrived)
        });
        if numbered.is_err() {
            // The identity can have changed while the body came.
            machines::identify(&self.pool, shown).await?;
        }
        numbered
    }
}

/// NOTE: a report names the Machine of its join, also after a person continued an older record with the Agent.
fn check(report: Report, agent: &KnownAgent) -> std::result::Result<Report, machines::Error> {
    if !report.is_permitted() {
        return Err(machines::Error::InvalidRequest);
    }
    if Uuid::parse_str(&report.machine_id) != Ok(agent.joined_as) {
        return Err(machines::Error::OtherMachine);
    }
    Ok(report)
}

/// The error shape of the API, so that each answer of the Server has one shape.
fn refuse(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({"error": {"code": code, "message": message, "details": {}}});
    (status, Json(body)).into_response()
}
