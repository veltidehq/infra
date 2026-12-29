//! The limits of connections with a certificate: their number, their places and their time.

use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;

use super::{AT_ONCE, RENEWAL, Site, WORK, assert_held, head, renewed, said};
use crate::TestResult;

/// The places for all connections that showed no certificate yet.
const PLACES: usize = 100;
/// The connections of one identity together.
const OF_ONE_AGENT: usize = 10;
/// From the accept to the end of a connection with a certificate.
const CONNECTION_LIMIT: Duration = Duration::from_secs(80);

#[tokio::test]
async fn container_100_waiting_agents_take_no_place_of_a_join() -> TestResult {
    let mut site = Site::start("places_of_agents").await?;
    let mut waiting = Vec::new();
    while waiting.len() < PLACES {
        let name = format!("web-{}", waiting.len());
        let shown = site.join(&name).await?.shown()?;
        for _ in 0..OF_ONE_AGENT {
            waiting.push(site.begin_work(&shown).await?);
        }
    }
    assert_held(&mut waiting, Duration::from_secs(1)).await?;
    let begin = Instant::now();
    let agent = site.join("db-01").await?;
    let mut one_more = site.begin_work(&agent.shown()?).await?;
    let time = begin.elapsed();
    assert!(time < AT_ONCE, "a join and an Agent needed {time:?}");
    assert_held([&mut one_more], AT_ONCE / 5).await?;
    assert_held(&mut waiting, Duration::from_millis(20)).await?;
    drop((waiting, one_more));
    site.stop().await
}

#[tokio::test]
async fn container_one_agent_has_at_most_10_connections() -> TestResult {
    let mut site = Site::start("ten_connections").await?;
    let shown = site.join("web-01").await?.shown()?;
    let other = site.join("web-02").await?.shown()?;
    let mut waiting = Vec::new();
    for _ in 0..OF_ONE_AGENT {
        waiting.push(site.begin_work(&shown).await?);
    }
    // The Server counts a connection after its handshake, so each of the ten has its place now.
    assert_held(&mut waiting, Duration::from_secs(1)).await?;
    for path in [WORK, RENEWAL] {
        let begin = Instant::now();
        let said = site
            .say(Some(&shown), ["POST", path], &shown.body())
            .await?;
        assert_eq!(said, "", "connection 11 has an answer: {path}");
        let time = begin.elapsed();
        assert!(time < AT_ONCE, "connection 11 ended after {time:?}");
    }
    let answer = site
        .ask(Some(&other), ["POST", RENEWAL], &other.body())
        .await?;
    renewed(&answer)?;
    assert_held(&mut waiting, Duration::from_millis(20)).await?;

    // An Agent that leaves gives its place back at once, and not after the 60 s of its request.
    drop(waiting.pop());
    let begin = Instant::now();
    let renewal = ["POST", RENEWAL];
    while site
        .say(Some(&shown), renewal, &shown.body())
        .await?
        .is_empty()
    {
        let time = begin.elapsed();
        assert!(time < AT_ONCE, "the place is still taken after {time:?}");
    }
    assert_held(&mut waiting, Duration::from_millis(20)).await?;
    drop(waiting);
    site.stop().await
}

#[tokio::test]
async fn container_a_silent_connection_with_a_certificate_ends_after_80_s() -> TestResult {
    let mut site = Site::start("silent_with_certificate").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let half_a_head = format!("POST {WORK} HTTP/1.1\r\nHost: inf");
    let half_a_body = head("POST", WORK, 900) + "{";
    let port = &site;
    let ends = async |name: &str, text: &str| -> TestResult {
        let begin = Instant::now();
        let mut stream = port.connect(Some(&shown)).await?;
        stream.write_all(text.as_bytes()).await?;
        stream.flush().await?;
        said(stream).await?;
        let time = begin.elapsed();
        let is_in_time = time > CONNECTION_LIMIT - AT_ONCE && time < CONNECTION_LIMIT * 9 / 8;
        assert!(is_in_time, "{name}: it ended after {time:?}");
        Ok(())
    };
    let (silent, head, body) = tokio::join!(
        ends("no request", ""),
        ends("half a head", &half_a_head),
        ends("half a body", &half_a_body),
    );
    for ended in [silent, head, body] {
        ended?;
    }
    site.stop().await
}
