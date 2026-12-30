//! A pretend source of the Vulnerability Data on this computer. It answers as the test says, and keeps each request.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CONTENT_LENGTH, LOCATION};
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use tokio::net::TcpListener;
use tokio::time::sleep;

use crate::TestResult;
use crate::pretend_data::Data;

pub const LISTING: &str = "/databases/v6/latest.json";

#[derive(Clone)]
pub enum Reply {
    Gives(Vec<u8>),
    Says(u16),
    LeadsTo(&'static str),
    /// The connection breaks after this part.
    Breaks(Vec<u8>),
    /// No answer until the test changes the reply.
    Waits,
}

struct Replies {
    listing: Reply,
    file: Reply,
    /// The path of each request.
    asked: Vec<String>,
}

pub struct Source {
    /// The value for `INFRA_DATA_SOURCE`.
    pub address: String,
    replies: Arc<Mutex<Replies>>,
}

impl Source {
    pub async fn start(data: &Data) -> TestResult<Self> {
        let replies = Arc::new(Mutex::new(Replies {
            listing: Reply::Waits,
            file: Reply::Waits,
            asked: Vec::new(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = format!("http://{}{LISTING}", listener.local_addr()?);
        let router = Router::new()
            .fallback(answer)
            .with_state(Arc::clone(&replies));
        tokio::spawn(async move { axum::serve(listener, router).await });
        let source = Self { address, replies };
        source.publish(data);
        Ok(source)
    }

    /// The source has this data now.
    pub fn publish(&self, data: &Data) {
        let listing = data.listing().to_string().into_bytes();
        self.reply(Reply::Gives(listing), Reply::Gives(data.archive.clone()));
    }

    pub fn reply(&self, listing: Reply, file: Reply) {
        let mut replies = lock(&self.replies);
        (replies.listing, replies.file) = (listing, file);
    }

    /// The requests since the last call.
    pub fn asked(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.replies).asked)
    }
}

fn lock(replies: &Mutex<Replies>) -> std::sync::MutexGuard<'_, Replies> {
    replies.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The path of the file in the folder of the listing.
pub fn path_of(data: &Data) -> String {
    LISTING.replace("latest.json", &data.file)
}

async fn answer(State(replies): State<Arc<Mutex<Replies>>>, uri: Uri) -> Response {
    let is_listing = uri.path() == LISTING;
    lock(&replies).asked.push(uri.path().to_owned());
    loop {
        let reply = {
            let replies = lock(&replies);
            if is_listing {
                replies.listing.clone()
            } else {
                replies.file.clone()
            }
        };
        let mut response = Response::new(Body::empty());
        match reply {
            Reply::Waits => {
                sleep(Duration::from_millis(20)).await;
                continue;
            }
            Reply::Gives(body) => *response.body_mut() = body.into(),
            Reply::Says(status) => {
                let failure = StatusCode::INTERNAL_SERVER_ERROR;
                *response.status_mut() = StatusCode::from_u16(status).unwrap_or(failure);
            }
            Reply::LeadsTo(address) => {
                *response.status_mut() = StatusCode::FOUND;
                let headers = response.headers_mut();
                headers.insert(LOCATION, address.parse().unwrap_or(0.into()));
            }
            Reply::Breaks(part) => {
                // hyper closes the connection when the body is shorter than its length.
                let length = part.len() as u64 + 1;
                response.headers_mut().insert(CONTENT_LENGTH, length.into());
                *response.body_mut() = Body::new(Part(Some(part)));
            }
        }
        return response;
    }
}

/// A body that does not know its own length, so that hyper believes the header.
struct Part(Option<Vec<u8>>);

impl axum::body::HttpBody for Part {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let part = self.0.take();
        std::task::Poll::Ready(part.map(|part| Ok(hyper::body::Frame::data(part.into()))))
    }
}
