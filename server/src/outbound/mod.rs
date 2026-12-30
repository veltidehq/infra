//! The only way in which the Server sends a request. It connects only to an address that it checked, also after a redirect.

mod addresses;

use std::error::Error as _;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::StatusCode;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::{Attempt, Policy};
use reqwest::{Client, Url};
use url::Host;

use addresses::is_forbidden;

const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// The longest time without a byte from the other side.
const SILENCE_LIMIT: Duration = Duration::from_secs(30);
const MOST_REDIRECTS: usize = 5;

/// NOTE: only a general reason, because a person who can choose an address must not learn what is in the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The address, or one to which it leads, is forbidden.
    AddressRefused,
    /// No name, no connection, no TLS, too slow, or a connection that broke.
    Unreachable,
    /// This Server cannot send requests at all, for example without the certificate authorities of the system.
    NotReady,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AddressRefused => "Infra never connects to this address",
            Self::Unreachable => "the other side did not answer",
            Self::NotReady => "the client for requests cannot start",
        })
    }
}

impl std::error::Error for Error {}

/// The general reason. Only the log gets the cause, without the address, which can have a secret.
fn reason_of(error: reqwest::Error) -> Error {
    let error = error.without_url();
    let mut causes = error.to_string();
    let mut reason = Error::Unreachable;
    let mut next = error.source();
    while let Some(cause) = next {
        causes = format!("{causes}: {cause}");
        if let Some(refusal) = cause.downcast_ref::<Error>() {
            reason = *refusal;
        }
        next = cause.source();
    }
    tracing::warn!(cause = causes, "a request of the Server failed");
    reason
}

#[derive(Clone)]
pub struct Outbound(Client);

/// An answer of the other side, also one that says that something failed.
pub struct Response(reqwest::Response);

impl Outbound {
    pub fn new() -> Result<Self, Error> {
        Self::with_lookup(SystemLookup)
    }

    fn with_lookup(lookup: impl Resolve + 'static) -> Result<Self, Error> {
        let client = Client::builder()
            .dns_resolver(CheckedLookup(Arc::new(lookup)))
            .redirect(Policy::custom(follow))
            // NOTE: a proxy does its own lookup, so nobody would check the address.
            .no_proxy()
            .referer(false)
            // Each request checks its address again.
            .pool_max_idle_per_host(0)
            .connect_timeout(CONNECT_LIMIT)
            .read_timeout(SILENCE_LIMIT)
            .user_agent("Infra")
            .build();
        Ok(Self(client.map_err(|_| Error::NotReady)?))
    }

    pub async fn get(&self, address: &Url) -> Result<Response, Error> {
        check_literal(address)?;
        let sent = self.0.get(address.clone()).send().await;
        Ok(Response(sent.map_err(reason_of)?))
    }
}

impl Response {
    pub fn status(&self) -> StatusCode {
        self.0.status()
    }

    /// What the other side said about it.
    pub fn length(&self) -> Option<u64> {
        self.0.content_length()
    }

    /// `None` at the end. An answer that is shorter than its length is an error.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        self.0.chunk().await.map_err(reason_of)
    }
}

fn follow(attempt: Attempt<'_>) -> reqwest::redirect::Action {
    match check_redirect(attempt.previous(), attempt.url()) {
        Ok(()) => attempt.follow(),
        Err(refusal) => attempt.error(refusal),
    }
}

/// `previous` has each address before `to`, the first one first.
fn check_redirect(previous: &[Url], to: &Url) -> Result<(), Error> {
    let has_tls = previous.last().is_some_and(|from| from.scheme() == "https");
    if previous.len() > MOST_REDIRECTS || (has_tls && to.scheme() != "https") {
        return Err(Error::Unreachable);
    }
    check_literal(to)
}

/// An address without a name, for which nobody asks the lookup.
fn check_literal(address: &Url) -> Result<(), Error> {
    let literal = match address.host() {
        Some(Host::Ipv4(address)) => address.into(),
        Some(Host::Ipv6(address)) => address.into(),
        Some(Host::Domain(_)) | None => return Ok(()),
    };
    if is_forbidden(literal) {
        return Err(Error::AddressRefused);
    }
    Ok(())
}

struct SystemLookup;

impl Resolve for SystemLookup {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let found: Addrs = Box::new(found.collect::<Vec<_>>().into_iter());
            Ok(found)
        })
    }
}

/// Refuses the whole answer when one address in it is forbidden, because the client can try each one.
struct CheckedLookup<L>(Arc<L>);

impl<L: Resolve + 'static> Resolve for CheckedLookup<L> {
    fn resolve(&self, name: Name) -> Resolving {
        let lookup = Arc::clone(&self.0);
        Box::pin(async move {
            let found: Vec<_> = lookup.resolve(name).await?.collect();
            if found.iter().any(|address| is_forbidden(address.ip())) {
                return Err(Error::AddressRefused.into());
            }
            let found: Addrs = Box::new(found.into_iter());
            Ok(found)
        })
    }
}

#[cfg(test)]
mod tests;
