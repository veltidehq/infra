//! What the Agent port reads of a request: its path, and its message up to a limit.

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request};
use infra_protocol::read;
use serde::de::DeserializeOwned;

use crate::machines;

/// Empty for a request that the port never answers, which is one without `POST` or with a query.
pub fn path_of(request: &Request<Body>) -> &str {
    let address = request.uri();
    let is_good = request.method() == Method::POST && address.query().is_none();
    if is_good { address.path() } else { "" }
}

pub async fn read_body<T: DeserializeOwned>(
    request: Request<Body>,
    limit: usize,
) -> Result<T, machines::Error> {
    let body = to_bytes(request.into_body(), limit).await.ok();
    body.and_then(|body| read(&body))
        .ok_or(machines::Error::InvalidRequest)
}
