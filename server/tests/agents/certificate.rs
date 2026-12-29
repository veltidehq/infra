//! Which certificates open the Agent port, and which requests a good one opens.

use std::time::Instant;

use rcgen::{ExtendedKeyUsagePurpose, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::HandshakeKind;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::{
    AT_ONCE, RENEWAL, REPORT, SESSION, Site, UNKNOWN, WORK, assert_held, head, renewed, said,
};
use crate::history::entries;
use crate::machines::MACHINE_JOINED;
use crate::pretend_agent::{JOIN, Joined, PretendAgent, settings, shake_hands_with};
use crate::running_infra::Answer;
use crate::signer::{DAY, Fields, HOUR, Signer};
use crate::{TestResult, refusal, refused};

#[tokio::test]
async fn container_work_and_renewal_need_the_certificate_of_an_agent() -> TestResult {
    let mut site = Site::start("foreign_certificate").await?;
    let agent = site.join("web-01").await?;
    for path in [SESSION, WORK, RENEWAL, REPORT] {
        let answer = site
            .ask(None, ["POST", path], &agent.session.body())
            .await?;
        let expected = refused(401, "certificate_required");
        assert_eq!(refusal(&answer), expected, "{path} without a certificate");
    }

    let own = Signer::of(&site.infra).await?;
    let another = Signer::another()?;
    let other_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let good = Fields::of_an_agent(agent.identity, 1)?;
    let expired = Fields::of_an_expired_agent(agent.identity, 1)?;
    let for_a_server = |fields: Fields| Fields {
        key_use: ExtendedKeyUsagePurpose::ServerAuth,
        ..fields
    };
    let later = Fields {
        begin: HOUR,
        ..Fields::of_an_agent(agent.identity, 1)?
    };
    // An Agent has the key of its own certificate, so it can sign another one with it.
    let key = KeyPair::try_from(agent.key.serialized_der())?;
    let as_authority = Signer::from_parts(&agent.certificate, key)?;
    let by_an_agent = as_authority.sign(&good, &other_key)?;
    let foreign = [
        ("another authority", agent.shown_with(&another, &good)?),
        (
            "another authority, expired",
            agent.shown_with(&another, &expired)?,
        ),
        (
            "for a Server",
            agent.shown_with(&own, &for_a_server(Fields::of_an_agent(agent.identity, 1)?))?,
        ),
        (
            "for a Server, expired",
            agent.shown_with(
                &own,
                &for_a_server(Fields::of_an_expired_agent(agent.identity, 1)?),
            )?,
        ),
        ("it begins later", agent.shown_with(&own, &later)?),
        (
            "another key",
            agent.shown_as(&[&agent.certificate], &other_key)?,
        ),
        (
            "another key, expired",
            agent.shown_as(&[&own.sign(&expired, &agent.key)?], &other_key)?,
        ),
        (
            "signed by an Agent",
            agent.shown_as(&[&by_an_agent, &agent.certificate], &other_key)?,
        ),
    ];
    for (_, shown) in &foreign {
        site.keep_secret(&shown.certificate.cert[0]);
    }
    for (name, shown) in &foreign {
        for path in [SESSION, WORK, RENEWAL, REPORT, "/"] {
            let begin = Instant::now();
            let said = site.say(Some(shown), ["POST", path], &shown.body()).await?;
            assert_eq!(said, "", "{name}: {path}");
            let time = begin.elapsed();
            assert!(time < AT_ONCE, "{name}: {path} ended after {time:?}");
        }
    }

    // The control: the same signer with nothing wrong, so each refusal above had only the cause of its name.
    for fields in [good, expired] {
        let shown = agent.shown_with(&own, &fields)?;
        let answer = site
            .ask(Some(&shown), ["POST", RENEWAL], &shown.body())
            .await?;
        renewed(&answer)?;
    }
    let mut held = site.begin_work(&agent.shown()?).await?;
    assert_held([&mut held], AT_ONCE / 5).await?;
    drop(held);
    site.stop().await
}

/// A session that continues has no new check of the certificate, so it would also outlive its end.
#[tokio::test]
async fn container_no_connection_continues_an_older_one() -> TestResult {
    let mut site = Site::start("no_resumption").await?;
    let agent = site.join("web-01").await?;
    let settings = settings(&site.authority, Some(&agent.shown()?.certificate))?;
    for number in [1, 2, 3] {
        let stream = TcpStream::connect(&site.infra.agent_port).await?;
        let mut stream = shake_hands_with(stream, settings.clone()).await?;
        let kind = stream.get_ref().1.handshake_kind();
        assert_eq!(kind, Some(HandshakeKind::Full), "connection {number}");
        let body = agent.session.body();
        let request = head("POST", RENEWAL, body.len()) + &body;
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        // It reads to the end, so the client has each ticket for a next session.
        renewed(&Answer::read(&said(stream).await?)?)?;
    }
    site.stop().await
}

#[tokio::test]
async fn container_a_good_certificate_opens_only_the_five_requests() -> TestResult {
    let mut site = Site::start("only_five_requests").await?;
    let agent = site.join("web-01").await?;
    let shown = agent.shown()?;
    let mut expected = entries(&site.infra).await?;
    let with_a_query = [WORK, RENEWAL, JOIN, REPORT, SESSION].map(|path| format!("{path}?x=1"));
    let [work, renewal, join, report, session] = &with_a_query;
    for request in [
        ["GET", WORK],
        ["PUT", WORK],
        ["GET", RENEWAL],
        ["DELETE", RENEWAL],
        ["GET", REPORT],
        ["GET", JOIN],
        ["GET", SESSION],
        ["POST", session],
        ["POST", work],
        ["POST", renewal],
        ["POST", join],
        ["POST", "/agent/v1/work/more"],
        ["POST", "/agent/v2/work"],
        ["POST", report],
        ["POST", UNKNOWN],
        ["POST", "/"],
        ["GET", "/healthz"],
        ["GET", "/api/v1/machines"],
    ] {
        let answer = site.ask(Some(&shown), request, &shown.body()).await?;
        assert_eq!(refusal(&answer), refused(404, "not_found"), "{request:?}");
    }
    // The answer comes before the body, which never comes here.
    let answer = site.ask_without_body(&shown, UNKNOWN).await?;
    assert_eq!(refusal(&answer), refused(404, "not_found"));
    assert_eq!(entries(&site.infra).await?, expected, "a refusal");

    // A join works as before, also with a certificate that ended, and always makes a new Machine.
    let own = Signer::of(&site.infra).await?;
    let ended = Fields {
        end: -DAY,
        ..Fields::of_an_expired_agent(agent.identity, 1)?
    };
    // A join comes before the check of the identity.
    let without_a_name = Fields {
        name: None,
        ..Fields::of_an_agent(agent.identity, 1)?
    };
    let ended = agent.shown_with(&own, &ended)?;
    let unknown = agent.shown_with(&own, &without_a_name)?;
    for shown in [&shown, &ended, &unknown] {
        let new = PretendAgent::new()?;
        site.secrets.extend(new.secrets());
        let body = new.body(&site.proof.token, "web-01").to_string();
        let answer = site.ask(Some(shown), ["POST", JOIN], &body).await?;
        let joined = Joined::read(&answer)?;
        assert_ne!(joined.machine_id, agent.machine_id);
        expected.push(MACHINE_JOINED.to_owned());
        let unreadable = json!({"protocol_version": 1}).to_string();
        let answer = site.ask(Some(shown), ["POST", JOIN], &unreadable).await?;
        assert_eq!(refusal(&answer), refused(400, "invalid_request"));
    }
    assert_eq!(entries(&site.infra).await?, expected, "the joins");
    site.stop().await
}
