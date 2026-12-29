//! The answers to an Agent that joined: its next work, its report and the renewal of its certificate.

use std::time::Instant;

use axum::Json;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response, Result};
use infra_protocol::{
    AGENT_REQUEST_LIMIT, AgentRequest, HOLD, Operation, RENEWAL_PATH, REPORT_LIMIT, REPORT_PATH,
    Report, ReportAnswer, WORK_PATH, WorkAnswer,
};
use serde_json::json;
use tokio::time::sleep;
use uuid::Uuid;

use super::AgentPort;
use super::request::{path_of, read_body};
use crate::history::Reason;
use crate::inventory;
use crate::machines::{self, ClientCertificate};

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
            RENEWAL_PATH => self.renew(request, shown).await,
            _ if shown.has_ended() => Err(machines::Error::CertificateExpired.into()),
            WORK_PATH => self.next_work(request, shown, machine).await,
            REPORT_PATH => self.take_report(request, shown, arrived).await,
            _ => Ok(refuse(
                StatusCode::NOT_FOUND,
                "not_found",
                "The Agent port has no such address.",
            )),
        }
    }

    async fn renew(&self, request: Request<Body>, shown: &ClientCertificate) -> Result<Response> {
        let body = read_body::<AgentRequest>(request, AGENT_REQUEST_LIMIT).await;
        // Somebody can have revoked the Agent while the body came.
        let machine = machines::identify(&self.pool, shown).await?;
        body?;
        let answer = machines::renew(&self.authority, machine, shown)?;
        Ok(Json(answer).into_response())
    }

    /// A report is the only work now. Without it, the request waits for the whole time.
    async fn next_work(
        &self,
        request: Request<Body>,
        shown: &ClientCertificate,
        machine: Uuid,
    ) -> Result<Response> {
        let body = read_body::<AgentRequest>(request, AGENT_REQUEST_LIMIT).await;
        let is_report_due = inventory::is_report_due(&self.pool, machine).await?;
        // Somebody can have revoked the Agent since the request came, so this is the last question before each answer.
        machines::identify(&self.pool, shown).await?;
        body?;
        if !is_report_due {
            sleep(HOLD).await;
            machines::identify(&self.pool, shown).await?;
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
        arrived: Instant,
    ) -> Result<Response> {
        let report = read_body::<Report>(request, REPORT_LIMIT).await;
        // The identity can have changed while the report came.
        let machine = machines::identify(&self.pool, shown).await?;
        let report = match report.and_then(|report| check(report, machine)) {
            Ok(report) => report,
            Err(error) => {
                let refusal = error.into_response();
                let code = refusal.extensions().get::<Reason>().map(|one| one.code);
                tracing::warn!(%machine, code, "Infra refused a report");
                return Ok(refusal);
            }
        };
        inventory::save(&self.pool, machine, shown, arrived, &report).await?;
        Ok(Json(ReportAnswer {}).into_response())
    }
}

fn check(report: Report, machine: Uuid) -> std::result::Result<Report, machines::Error> {
    if !report.is_permitted() {
        return Err(machines::Error::InvalidRequest);
    }
    if Uuid::parse_str(&report.machine_id) != Ok(machine) {
        return Err(machines::Error::OtherMachine);
    }
    Ok(report)
}

/// The error shape of the API, so that each answer of the Server has one shape.
fn refuse(status: StatusCode, code: &str, message: &str) -> Response {
    let body = json!({"error": {"code": code, "message": message, "details": {}}});
    (status, Json(body)).into_response()
}
