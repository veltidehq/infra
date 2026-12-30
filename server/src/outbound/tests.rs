//! Tests of the requests with a lookup of the test and a server on this computer.

use std::net::SocketAddr;
use std::sync::Mutex;

use axum::Router;
use axum::http::Uri;
use axum::response::{IntoResponse, Redirect};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use super::*;

/// Gives one answer after the other, and the last one for each further question.
struct Answers(Mutex<Vec<Vec<SocketAddr>>>);

impl Resolve for Answers {
    fn resolve(&self, _: Name) -> Resolving {
        let mut answers = self.0.lock().unwrap();
        let next = if answers.len() > 1 {
            answers.remove(0)
        } else {
            answers[0].clone()
        };
        Box::pin(async move {
            let next: Addrs = Box::new(next.into_iter());
            Ok(next)
        })
    }
}

fn outbound(answers: &[&[SocketAddr]]) -> Outbound {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let answers = answers.iter().map(|answer| answer.to_vec()).collect();
    Outbound::with_lookup(Answers(Mutex::new(answers))).unwrap()
}

fn metadata(port: u16) -> SocketAddr {
    SocketAddr::from(([169, 254, 169, 254], port))
}

/// Answers `/hello`, sends `/to/<address>` to that address, and `/again/<n>` to itself n times.
async fn server() -> SocketAddr {
    let answer = async |uri: Uri| {
        let path = uri.path();
        if let Some(to) = path.strip_prefix("/to/") {
            return Redirect::temporary(to).into_response();
        }
        match path.strip_prefix("/again/").map(str::parse::<u8>) {
            Some(Ok(0)) | None => "hello".into_response(),
            Some(Ok(left)) => Redirect::temporary(&format!("/again/{}", left - 1)).into_response(),
            Some(Err(_)) => StatusCode::BAD_REQUEST.into_response(),
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new().fallback(answer);
    tokio::spawn(async move { axum::serve(listener, router).await });
    address
}

async fn get(outbound: &Outbound, address: &str) -> Result<String, Error> {
    let mut response = outbound.get(&address.parse().unwrap()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let mut said = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        said.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(said).unwrap())
}

#[tokio::test]
async fn a_name_leads_to_the_checked_address_and_a_second_answer_is_checked_too() {
    let server = server().await;
    let outbound = outbound(&[&[server], &[metadata(server.port())]]);
    let address = format!("http://data.example:{}/hello", server.port());
    assert_eq!(get(&outbound, &address).await, Ok("hello".to_owned()));
    let second = get(&outbound, &address).await;
    assert_eq!(second, Err(Error::AddressRefused));
}

#[tokio::test]
async fn one_forbidden_address_refuses_the_whole_answer() {
    let server = server().await;
    let address = format!("http://data.example:{}/hello", server.port());
    for answer in [
        [server, metadata(server.port())],
        [metadata(server.port()), server],
    ] {
        let outbound = outbound(&[&answer]);
        assert_eq!(get(&outbound, &address).await, Err(Error::AddressRefused));
    }
}

#[tokio::test]
async fn a_forbidden_literal_is_refused_in_each_way_to_write_it() {
    let outbound = outbound(&[&[]]);
    for host in [
        "169.254.169.254",
        "0xa9fea9fe",
        "2852039166",
        "169.254.43518",
        "[::ffff:169.254.169.254]",
        "[fe80::1]",
        "[fd00:ec2::254]",
    ] {
        let answer = get(&outbound, &format!("http://{host}/latest/meta-data")).await;
        assert_eq!(answer, Err(Error::AddressRefused), "{host}");
    }
}

#[tokio::test]
async fn a_redirect_is_checked_as_the_first_address() {
    let server = server().await;
    let port = server.port();
    let redirect = |to: &str| format!("http://{server}/to/{to}");
    let outbound = outbound(&[&[metadata(port)]]);
    for host in ["169.254.169.254", "metadata.example"] {
        let answer = get(&outbound, &redirect(&format!("http://{host}/"))).await;
        assert_eq!(answer, Err(Error::AddressRefused), "{host}");
    }
    let good = redirect(&format!("http://{server}/hello"));
    assert_eq!(get(&outbound, &good).await, Ok("hello".to_owned()));
    let hops = |number: usize| format!("http://{server}/again/{number}");
    let most = get(&outbound, &hops(MOST_REDIRECTS)).await;
    assert_eq!(most, Ok("hello".to_owned()));
    let more = get(&outbound, &hops(MOST_REDIRECTS + 1)).await;
    assert_eq!(more, Err(Error::Unreachable));
}

/// The rule itself, because a test server with TLS would need an authority that this computer trusts.
#[test]
fn a_redirect_never_leaves_tls() {
    let check = |from: &str, to: &str| {
        let (from, to): (Url, Url) = (from.parse().unwrap(), to.parse().unwrap());
        check_redirect(&[from], &to)
    };
    let refused = check("https://a.example", "http://a.example");
    assert_eq!(refused, Err(Error::Unreachable));
    assert_eq!(check("https://a.example", "https://b.example"), Ok(()));
    assert_eq!(check("http://a.example", "http://b.example"), Ok(()));
}

#[tokio::test]
async fn a_failure_gives_only_a_general_reason() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let outbound = outbound(&[&[]]);
    for host in [address.to_string(), "no.example".to_owned()] {
        let answer = get(&outbound, &format!("http://{host}/")).await;
        assert_eq!(answer, Err(Error::Unreachable), "{host}");
    }
}

#[tokio::test]
async fn an_answer_that_is_shorter_than_its_length_is_an_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhalf";
        client.write_all(answer).await.unwrap();
        client.shutdown().await.unwrap();
    });
    let answer = get(&outbound(&[&[]]), &format!("http://{address}/")).await;
    assert_eq!(answer, Err(Error::Unreachable));
}

/// The clock of the test goes on by itself while nothing happens, so nobody waits here.
#[tokio::test(start_paused = true)]
async fn a_side_that_says_nothing_more_is_no_answer_after_30_s() {
    let start: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nhalf";
    for said in [b"".as_slice(), start] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            client.write_all(said).await.unwrap();
            std::future::pending::<()>().await;
        });
        let begin = tokio::time::Instant::now();
        let answer = get(&outbound(&[&[]]), &format!("http://{address}/")).await;
        assert_eq!(answer, Err(Error::Unreachable));
        let seconds = begin.elapsed().as_secs();
        assert!((30..=31).contains(&seconds), "after {seconds} s");
    }
}
