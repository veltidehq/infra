//! A join that Infra cannot read: no field, name, version, proof or certificate request of another form gets through.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P521_SHA384, PKCS_ED25519,
};
use serde_json::{Value, json};

use super::{assert_joined, authority, join_refusal};
use crate::history::entries;
use crate::joining::new_proof;
use crate::pretend_agent::{JOIN, Joined, PretendAgent, ask};
use crate::running_infra::Infra;
use crate::{BODY_LIMIT, TestResult, refused, secrets, signed_in_browser};

/// A key on the curve P-256 with a signature of ECDSA with SHA-384, as `openssl req -sha384` makes it.
/// A check of only the signature algorithm takes it for a key on the curve P-384.
const P256_WITH_SHA384: &str = "-----BEGIN CERTIFICATE REQUEST-----
MIHMMHMCAQAwETEPMA0GA1UEAwwGd2ViLTAxMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAE3n8glUiqgtc7TX7pZcou/1qmDDZ2b0Qj7jPqeq4rUeaqD5S32HuIeAvp
JsHYF5rUng1DE6uov0FAKPGHdfPyeKAAMAoGCCqGSM49BAMDA0kAMEYCIQC/9R0y
G4mHB7aWg+ZeBnCX0RqcsFducpI9Js8YAWhJQQIhAO/+KdZEPHyQG3zukh++Psbh
8uJnczulq8NkQerGM1t+
-----END CERTIFICATE REQUEST-----
";

const WRONG_HARDWARE_ID: &str = "4c4c4544-0042-no-hardware-id";

/// A request with a key of this type, with a good signature.
fn request_with(algorithm: &'static rcgen::SignatureAlgorithm) -> TestResult<String> {
    let key = KeyPair::generate_for(algorithm)?;
    let request = CertificateParams::default().serialize_request(&key)?;
    Ok(request.pem()?)
}

/// The same request with another subject, so its signature is not the one of its content.
fn changed(request: &str) -> TestResult<String> {
    let (title, content) = (
        "-----BEGIN CERTIFICATE REQUEST-----",
        "rcgen self signed cert",
    );
    let base64: String = request
        .lines()
        .filter(|line| !line.starts_with('-'))
        .collect();
    let mut der = STANDARD.decode(base64)?;
    let place = der
        .windows(content.len())
        .position(|part| part == content.as_bytes());
    der[place.ok_or("the request has another subject")?] ^= 1;
    let base64 = STANDARD.encode(der);
    let end = title.replace("BEGIN", "END");
    Ok(format!("{title}\n{base64}\n{end}\n"))
}

#[tokio::test]
async fn container_a_join_that_infra_cannot_read_is_refused() -> TestResult {
    let infra = Infra::start("unreadable_join").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let agent = PretendAgent::new()?;
    let good = agent.body(&proof.token, "web-01");
    let with = |field: &str, value: Value| {
        let mut body = good.clone();
        body[field] = value;
        body.to_string()
    };
    let without = |field: &str| {
        let mut body = good.clone();
        body.as_object_mut().and_then(|body| body.remove(field));
        body.to_string()
    };
    // The longest body that Infra reads, and one byte more. The Server ignores a field that it does not know.
    let around = with("padding", json!("")).len();
    let longest = with("padding", json!("x".repeat(BODY_LIMIT - around)));
    let too_long = with("padding", json!("x".repeat(BODY_LIMIT - around + 1)));
    assert_eq!(
        (longest.len(), too_long.len()),
        (BODY_LIMIT, BODY_LIMIT + 1)
    );
    let secret = proof.token.rsplit('.').next().ok_or("no secret")?;

    let mut unreadable = vec![
        ("no body", String::new()),
        ("no JSON", format!("proof={}", proof.token)),
        ("only the proof", json!(proof.token).to_string()),
        (
            "the values without their names",
            json!([1, proof.token, agent.request, "web-01"]).to_string(),
        ),
        ("above 16 KiB", too_long),
        ("only the secret", with("proof", json!(secret))),
        (
            "a proof of another kind",
            with(
                "proof",
                json!(proof.token.replace("infra-agent.", "infra-reader.")),
            ),
        ),
        (
            "a proof that is too long",
            with("proof", json!(format!("{}A", proof.token))),
        ),
        (
            "a CSR that is no CSR",
            with("certificate_request", json!("no PEM")),
        ),
        (
            "a changed CSR",
            with("certificate_request", json!(changed(&agent.request)?)),
        ),
        (
            "P-256",
            with(
                "certificate_request",
                json!(request_with(&PKCS_ECDSA_P256_SHA256)?),
            ),
        ),
        (
            "P-256 with SHA-384",
            with("certificate_request", json!(P256_WITH_SHA384)),
        ),
        (
            "P-521 with SHA-384",
            with(
                "certificate_request",
                json!(request_with(&PKCS_ECDSA_P521_SHA384)?),
            ),
        ),
        (
            "Ed25519",
            with("certificate_request", json!(request_with(&PKCS_ED25519)?)),
        ),
    ];
    for version in [json!(0), json!(-1), json!("1"), Value::Null] {
        unreadable.push(("a wrong version", with("protocol_version", version)));
    }
    for name in [
        "",
        "web 01",
        "web/01",
        "wéb",
        "web-01\n",
        "<b>web</b>",
        "a:b",
    ] {
        unreadable.push(("a wrong name", with("name", json!(name))));
    }
    for hardware_id in [
        json!(WRONG_HARDWARE_ID),
        json!(""),
        json!(7),
        json!(["one"]),
        json!("0".repeat(37)),
    ] {
        unreadable.push(("a wrong hardware ID", with("hardware_id", hardware_id)));
    }
    unreadable.push(("a name of 65 signs", with("name", json!("a".repeat(65)))));
    for field in ["protocol_version", "proof", "certificate_request", "name"] {
        unreadable.push(("a field that is missing", without(field)));
    }

    let before = entries(&infra).await?;
    let authority = authority(&infra).await?;
    let ask = async |body: &str| ask(&infra.agent_port, &authority, "POST", JOIN, body).await;
    // The messages give the position and not the body, because the body has the proof.
    for (position, (name, body)) in unreadable.iter().enumerate() {
        let answer = ask(body).await?;
        let has_secret = answer.body.contains(secret);
        assert!(!has_secret, "{position}: the answer has the proof");
        let expected = refused(400, "invalid_request");
        assert_eq!(join_refusal(&answer), expected, "{position}: {name}");
    }
    assert_joined(&infra, 0, "after the refusals").await?;
    assert_eq!(entries(&infra).await?, before, "a refusal has an entry");
    // The limits from the good side, so each refusal above had only the cause that its name says.
    let every_sign = format!("{}.b_C-9", "a".repeat(58));
    assert_eq!(every_sign.len(), 64);
    let hardware_id = json!("4c4c4544-0042-3510-8052-b4c04f4d3432");
    for body in [
        longest,
        with("name", json!(every_sign)),
        with("hardware_id", hardware_id),
        with("hardware_id", Value::Null),
        good.to_string(),
    ] {
        Joined::read(&ask(&body).await?)?;
    }
    assert_joined(&infra, 5, "with good requests").await?;

    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    // Anybody can send one, because Infra reads it before the proof.
    secrets.push(WRONG_HARDWARE_ID.to_owned());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
