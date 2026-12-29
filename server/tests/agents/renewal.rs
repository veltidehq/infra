//! The renewal of a certificate: what one that ended still opens, what is new after it, and when it is due.

use std::time::Instant;

use serde_json::json;
use x509_parser::parse_x509_certificate;

use super::{
    AT_ONCE, HOLD, RENEWAL, REPORT, ROWS_WITHOUT_SESSIONS, SESSION, Site, UNKNOWN, WORK,
    assert_held, assert_no_work, renewed, said,
};
use crate::history::entries;
use crate::machines::assert_set_by_the_server;
use crate::pretend_agent::{JOIN, Joined};
use crate::running_infra::Answer;
use crate::signer::{DAY, Fields, Signer};
use crate::{TestResult, refusal, refused};

#[tokio::test]
async fn container_an_expired_certificate_opens_only_the_renewal() -> TestResult {
    let mut site = Site::start("expired").await?;
    let agent = site.join("web-01").await?;
    let own = Signer::of(&site.infra).await?;
    let just_ended = Fields {
        end: -2,
        ..Fields::of_an_agent(agent.identity, 1)?
    };
    // A Machine can be off for a long time.
    let long_ago = Fields {
        begin: -490 * DAY,
        end: -400 * DAY,
        ..Fields::of_an_agent(agent.identity, 1)?
    };
    let yesterday = Fields::of_an_expired_agent(agent.identity, 1)?;
    let with_a_query = format!("{RENEWAL}?x=1");
    for fields in [yesterday, just_ended, long_ago] {
        let expired = agent.shown_with(&own, &fields)?;
        for request in [
            ["POST", WORK],
            ["GET", WORK],
            ["POST", SESSION],
            ["GET", RENEWAL],
            ["POST", with_a_query.as_str()],
            ["GET", JOIN],
            ["POST", REPORT],
            ["GET", "/healthz"],
        ] {
            let begin = Instant::now();
            let answer = site.ask(Some(&expired), request, &expired.body()).await?;
            let expected = refused(401, "certificate_expired");
            assert_eq!(refusal(&answer), expected, "{request:?}");
            let time = begin.elapsed();
            assert!(time < AT_ONCE, "{request:?} waited for {time:?}");
        }
        let answer = site.ask_without_body(&expired, WORK).await?;
        assert_eq!(refusal(&answer), refused(401, "certificate_expired"));
        let answer = site
            .ask(Some(&expired), ["POST", RENEWAL], &expired.body())
            .await?;
        let new = agent.shown_as(&[&renewed(&answer)?], &agent.key)?;
        let mut waiting = site.begin_work(&new).await?;
        assert_held([&mut waiting], AT_ONCE / 5).await?;
        // The other requests are the ones of a good certificate again.
        let other = site.refusal(&new, UNKNOWN).await?;
        assert_eq!(other, refused(404, "not_found"));
    }
    site.stop().await
}

/// The begin, the end and the serial number of a certificate.
fn dates(certificate: &[u8]) -> TestResult<(i64, i64, Vec<u8>)> {
    let (_, read) = parse_x509_certificate(certificate)?;
    let validity = read.validity();
    let (begin, end) = (validity.not_before, validity.not_after);
    Ok((
        begin.timestamp(),
        end.timestamp(),
        read.raw_serial().to_vec(),
    ))
}

#[tokio::test]
async fn container_a_renewal_changes_only_the_end_date() -> TestResult {
    let mut site = Site::start("only_the_end").await?;
    let agent = site.join("web-01").await?;
    let other = site.join("web-02").await?;
    let own = Signer::of(&site.infra).await?;
    let rows = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await?;
    let written = entries(&site.infra).await?;
    let machine = agent.machine_id.to_string();
    let lines_with_the_machine = |log: &str| log.matches(&machine).count();

    // The message names another Machine, and nothing in it counts.
    let greedy = json!({
        "protocol_version": 1,
        "session_id": agent.session.id.to_string(),
        "request_number": agent.session.next_number(),
        "machine_id": other.machine_id.to_string(),
        "identity_id": other.identity.to_string(),
        "generation": 7,
        "certificate_request": "a request",
        "not_after": "2099-01-01T00:00:00Z",
    });
    let mut serials = vec![dates(&agent.certificate)?.2];
    // The second one is what an Agent does that lost the first answer.
    for (number, body) in [greedy.to_string(), agent.session.body()]
        .iter()
        .enumerate()
    {
        let before = site.infra.log()?;
        let shown = agent.shown()?;
        let answer = site.ask(Some(&shown), ["POST", RENEWAL], body).await?;
        let certificate = renewed(&answer)?;
        site.keep_secret(&certificate);
        let (begin, _, serial) = dates(&certificate)?;
        assert_eq!(begin, dates(&agent.certificate)?.0, "the begin date");
        assert!(!serials.contains(&serial), "a serial number again");
        serials.push(serial);
        let renewed = Joined {
            machine_id: agent.machine_id,
            certificate,
            authority: site.authority.clone(),
        };
        // The same ID, generation, key and use, and an end in 90 days.
        assert_set_by_the_server(&renewed, agent.identity, &agent.key)?;
        let log = site.infra.log()?;
        assert_eq!(log.lines().count(), before.lines().count() + 1);
        let added = lines_with_the_machine(&log) - lines_with_the_machine(&before);
        assert_eq!(added, 1, "renewal {number} in the log");
    }

    // An old begin date stays too. A Server clock that was ahead must not give each Agent one in the future.
    let old = own.sign(&Fields::of_an_expired_agent(agent.identity, 1)?, &agent.key)?;
    let shown = agent.shown_as(&[&old], &agent.key)?;
    let answer = site
        .ask(Some(&shown), ["POST", RENEWAL], &shown.body())
        .await?;
    let (begin, end, _) = dates(&renewed(&answer)?)?;
    let (old_begin, old_end, _) = dates(&old)?;
    assert_eq!(begin, old_begin);
    let gained = end - old_end - 91 * DAY;
    assert!(gained.abs() <= 60, "{gained} s beside 90 days from now");

    let is_same = site.infra.database.text(ROWS_WITHOUT_SESSIONS).await? == rows;
    assert!(is_same, "a renewal changed a row");
    assert_eq!(entries(&site.infra).await?, written, "a renewal");
    site.stop().await
}

#[tokio::test]
async fn container_a_renewal_is_due_in_the_last_30_days() -> TestResult {
    let mut site = Site::start("renewal_is_due").await?;
    let agent = site.join("web-01").await?;
    let own = Signer::of(&site.infra).await?;
    // The answer can come after 60 s, so both sides have some minutes.
    let minutes = 5 * 60;
    let mut waiting = Vec::new();
    for (end, is_due) in [
        (30 * DAY + minutes, false),
        (30 * DAY - minutes, true),
        (minutes, true),
    ] {
        let fields = Fields {
            end,
            ..Fields::of_an_agent(agent.identity, 1)?
        };
        let shown = agent.shown_with(&own, &fields)?;
        waiting.push((site.begin_work(&shown).await?, is_due));
    }
    // Else an Agent whose renewal fails asks again too soon.
    let streams = waiting.iter_mut().map(|(stream, _)| stream);
    assert_held(streams, HOLD - AT_ONCE).await?;
    for (stream, is_due) in waiting {
        assert_no_work(&Answer::read(&said(stream).await?)?, is_due)?;
    }
    site.stop().await
}
