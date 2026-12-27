//! Joins that the Server refuses: a proof that is not valid, a withdrawal at the same time, and a proof for another request.

use std::time::{Duration, Instant};

use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use uuid::Uuid;

use super::{
    MACHINES, ask_to_join, assert_joined, authority, delay, join, join_refusal, remove_delay,
    wait_for_delayed_write,
};
use crate::history::entries;
use crate::joining::{NewProof, PROOFS, new_proof, withdraw};
use crate::pretend_agent::{JOIN, Joined, PretendAgent, connect, send};
use crate::running_infra::Infra;
use crate::{SESSION, TestResult, refusal, refused, secrets, signed_in_browser};

const END: &str = "UPDATE machines.join_proofs SET created_at = now() - interval '1 day',
    expires_at = now() - interval '1 second' WHERE id = $1";
/// The Server keeps this number of refusals of one code in 10 minutes.
const LIMIT: usize = 10;
/// A proof of this Server that nobody made.
fn unknown_proof(known: &NewProof) -> TestResult<String> {
    let mut secret = [0; 32];
    rand::fill(&mut secret)?;
    let secret = URL_SAFE_NO_PAD.encode(secret);
    Ok(format!("infra-agent.{}.{secret}", known.fingerprint))
}

async fn end(infra: &Infra, proof: &NewProof) -> TestResult {
    let ended = sqlx::query(END).bind(proof.id);
    let ended = ended.execute(&infra.database.pool).await?;
    assert_eq!(ended.rows_affected(), 1);
    Ok(())
}

fn entry(code: &str) -> String {
    format!("machine_joined agent refused {code}")
}

#[tokio::test]
async fn container_a_proof_that_ended_or_was_withdrawn_is_refused() -> TestResult {
    let infra = Infra::start("refused_join").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let mut proofs = Vec::new();
    for _ in 0..4 {
        proofs.push(new_proof(&mut browser, &infra.database, "7 days").await?);
    }
    let [valid, ended, withdrawn, both] = &proofs[..] else {
        return Err("not four proofs".into());
    };
    for proof in [withdrawn, both] {
        let answer = withdraw(&mut browser, &infra, proof.id).await?;
        assert_eq!(answer.status, 204, "{answer:?}");
    }
    for proof in [ended, both] {
        end(&infra, proof).await?;
    }
    let unknown = unknown_proof(valid)?;

    let agent = PretendAgent::new()?;
    let mut expected = entries(&infra).await?;
    for (name, proof, code) in [
        ("ended", &ended.token, "proof_ended"),
        ("withdrawn", &withdrawn.token, "proof_withdrawn"),
        ("withdrawn, then ended", &both.token, "proof_withdrawn"),
        ("unknown", &unknown, "proof_unknown"),
    ] {
        let answer = ask_to_join(&infra, &agent.body(proof, "web-01")).await?;
        let secret = proof.rsplit('.').next().ok_or("no secret")?;
        let has_secret = answer.body.contains(secret);
        assert!(!has_secret, "{name}: the answer has the proof");
        assert_eq!(join_refusal(&answer), refused(403, code), "{name}");
        expected.push(entry(code));
        assert_eq!(entries(&infra).await?, expected, "{name}");
    }
    assert_joined(&infra, 0, "after the refusals").await?;

    // Everybody who can reach the port can send proofs, and nobody can delete an entry.
    for _ in 1..LIMIT + 2 {
        let answer = ask_to_join(&infra, &agent.body(&unknown, "web-01")).await?;
        assert_eq!(join_refusal(&answer), refused(403, "proof_unknown"));
    }
    expected.extend(vec![entry("proof_unknown"); LIMIT - 1]);
    *expected.last_mut().ok_or("no entry")? += " limit_reached";
    assert_eq!(entries(&infra).await?, expected, "the limit");
    // Another code has its own limit, and a valid proof still works.
    let answer = ask_to_join(&infra, &agent.body(&ended.token, "web-01")).await?;
    assert_eq!(join_refusal(&answer), refused(403, "proof_ended"));
    expected.push(entry("proof_ended"));
    assert_eq!(entries(&infra).await?, expected, "another code");
    join(&infra, &valid.token, "web-01").await?;
    assert_joined(&infra, 1, "with the valid proof").await?;

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proofs.iter().flat_map(NewProof::secrets));
    secrets.push(unknown);
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

/// After the 204 of a withdrawal, no join succeeds. PostgreSQL holds the first change, so the test knows the order.
#[tokio::test]
async fn container_a_withdrawal_wins_against_a_join() -> TestResult {
    let infra = Infra::start("withdrawal_wins").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let first = new_proof(&mut browser, &infra.database, "7 days").await?;
    let second = new_proof(&mut browser, &infra.database, "7 days").await?;
    let agent = PretendAgent::new()?;

    // The join came first, so the withdrawal waits for it, and the 204 comes after its Machine.
    delay(&infra, "INSERT ON machines.machines", 1.0).await?;
    let body = agent.body(&first.token, "web-01");
    let (joined, ended) = tokio::join!(ask_to_join(&infra, &body), async {
        wait_for_delayed_write(&infra).await?;
        let answer = withdraw(&mut browser, &infra, first.id).await?;
        assert_eq!(answer.status, 204, "{answer:?}");
        assert_joined(&infra, 1, "at the 204 after a join").await
    });
    ended?;
    Joined::read(&joined?)?;
    let answer = ask_to_join(&infra, &body).await?;
    let withdrawn = refused(403, "proof_withdrawn");
    assert_eq!(join_refusal(&answer), withdrawn, "after the 204");
    remove_delay(&infra).await?;

    // The withdrawal came first, so the join that waits for it finds a proof that is not valid.
    let is_withdrawal = "UPDATE OF withdrawn_at ON machines.join_proofs";
    delay(&infra, is_withdrawal, 1.0).await?;
    let body = agent.body(&second.token, "web-02");
    let (ended, refused_join) = tokio::join!(withdraw(&mut browser, &infra, second.id), async {
        wait_for_delayed_write(&infra).await?;
        ask_to_join(&infra, &body).await
    });
    assert_eq!(ended?.status, 204);
    assert_eq!(join_refusal(&refused_join?), withdrawn, "beside it");
    remove_delay(&infra).await?;
    assert_joined(&infra, 1, "after both withdrawals").await?;

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(first.secrets());
    secrets.extend(second.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}

#[tokio::test]
async fn container_a_proof_opens_only_the_join() -> TestResult {
    let infra = Infra::start("only_the_join").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let agent = PretendAgent::new()?;
    let body = agent.body(&proof.token, "web-01").to_string();
    let authority = authority(&infra).await?;
    let before = entries(&infra).await?;

    // The Agent port: each other address or method, with the proof in the body and in a header.
    let closed = refused(401, "certificate_required");
    let with_a_query = format!("{JOIN}?x=1");
    for (method, path) in [
        ("GET", JOIN),
        ("PUT", JOIN),
        ("DELETE", JOIN),
        ("POST", with_a_query.as_str()),
        ("POST", "/"),
        ("POST", "/agent/v1/report"),
        ("POST", "/agent/v1/join/more"),
        ("POST", "/agent/v2/join"),
        ("GET", MACHINES),
        ("POST", PROOFS),
        ("GET", "/healthz"),
    ] {
        let mut stream = connect(&infra.agent_port, &authority).await?;
        let length = body.len();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {length}",
            proof.token
        );
        let answer = send(&mut stream, &head, &body).await?;
        assert_eq!(join_refusal(&answer), closed, "{method} {path}");
        assert!(!answer.body.contains(&proof.token), "{method} {path}");
    }
    // The answer comes before the body, which never comes here.
    let mut stream = connect(&infra.agent_port, &authority).await?;
    let begin = Instant::now();
    let head = "POST /agent/v1/report HTTP/1.1\r\nContent-Length: 1000";
    let answer = send(&mut stream, head, "").await?;
    assert_eq!(join_refusal(&answer), closed, "without the body");
    assert!(begin.elapsed() < Duration::from_secs(5), "it read the body");
    assert_eq!(entries(&infra).await?, before, "a refusal has an entry");

    // The API: the proof is no session, in the cookie or in the body.
    let mut stranger = infra.browser();
    let cookie = (SESSION.to_owned(), proof.token.clone());
    stranger.cookies.extend([cookie]);
    let own = infra.url.clone();
    let withdrawal = format!("{PROOFS}/{}", proof.id);
    let signed_out = refused(401, "signed_out");
    for (method, path) in [
        ("GET", MACHINES),
        ("GET", PROOFS),
        ("POST", PROOFS),
        ("DELETE", &withdrawal),
    ] {
        let content = Some(("application/json", body.as_str()));
        let answer = stranger.send_body(method, path, &[&own], content).await?;
        assert_eq!(refusal(&answer), signed_out, "{method} {path}");
    }
    let without_origin = stranger.send("POST", PROOFS, &[]).await?;
    assert_eq!(refusal(&without_origin), refused(403, "wrong_origin"));
    // The port for browsers knows no join, so a join never goes over a connection without the check of the authority.
    let on_the_web_port = stranger.send_json("POST", JOIN, &body).await?;
    assert!(on_the_web_port.status >= 400, "{on_the_web_port:?}");
    let listed = browser.get(PROOFS).await?.json()?;
    let id = Uuid::parse_str(listed["join_proofs"][0]["id"].as_str().unwrap_or_default())?;
    let is_valid = &listed["join_proofs"][0]["is_valid"];
    assert_eq!((id, is_valid), (proof.id, &json!(true)));
    assert_joined(&infra, 0, "without a join").await?;

    join(&infra, &proof.token, "web-01").await?;
    assert_joined(&infra, 1, "with the join").await?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
