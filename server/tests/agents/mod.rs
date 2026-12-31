//! Agents that joined: what the Agent port answers to a certificate, when it asks for a report and what it does with one, how
//! long it holds a request, its limits, their sessions, two Agents with one identity, which Machines do not report, what
//! stays of one that somebody revoked or removed, and the record of one that somebody installed again.

mod certificate;
mod conflict;
mod conflict_meanwhile;
mod ending;
mod identity;
mod limits;
mod removal;
mod renewal;
mod replacement;
mod replacement_answers;
mod replacement_meanwhile;
mod replacement_refused;
mod report;
mod reporting;
mod revocation;
mod saving;
mod session;
mod sessions;
mod unreadable;
mod work;

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::KeyPair;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

use crate::joining::{NewProof, new_proof};
use crate::machines;
use crate::pretend_agent::{PretendAgent, SERVER_NAME, settings, shake_hands_with};
use crate::running_infra::{Answer, Browser, Infra, forms_in_a_log};
use crate::{TestResult, refusal, secrets, signed_in_browser};
use session::{Session, Shown};

const SESSION: &str = "/agent/v1/session";
const WORK: &str = "/agent/v1/work";
const RENEWAL: &str = "/agent/v1/renewal";
const REPORT: &str = "/agent/v1/report";
/// No request of the port.
const UNKNOWN: &str = "/agent/v1/update";
/// The Server holds a request for work so long when it has none.
const HOLD: Duration = Duration::from_secs(60);
/// More than the 60 s of a held request and the 80 s of its connection.
const ANSWER_LIMIT: Duration = Duration::from_secs(100);
/// Much less than each time limit of the Agent port, so an end in this time has another cause.
const AT_ONCE: Duration = Duration::from_secs(5);
/// A computer that runs many tests together is slow.
const EVALUATION_LIMIT: Duration = Duration::from_secs(20);
/// The reports with packages that no evaluation used yet. Nothing evaluates a Machine that somebody removed.
const NOT_EVALUATED: &str = "SELECT count(*) FROM inventory.inventories AS report
    JOIN machines.machines AS machine ON machine.id = report.machine_id AND machine.removed_at IS NULL
    LEFT JOIN inventory.evaluated AS last ON last.machine_id = report.machine_id
    WHERE last.reported_at IS DISTINCT FROM report.reported_at AND report.facts #>> '{packages,state}' = 'known'";
const IDENTITY: &str = "SELECT id FROM machines.identities WHERE machine_id = $1";

/// The rows of `crate::ROWS` without the sessions: a request that Infra refuses can still note its number there.
const ROWS_WITHOUT_SESSIONS: &str = "SELECT coalesce(string_agg(query_to_xml(\
        format('SELECT xmin, * FROM %I.%I', schemaname, tablename), true, false, '')::text, \
        '' ORDER BY schemaname, tablename), '') \
    FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema', 'river') \
        AND tablename NOT IN ('server_presence', 'agent_sessions')";

type Connection = TlsStream<TcpStream>;

/// An Agent that joined, with all that its Machine keeps.
struct Agent {
    machine_id: Uuid,
    identity: Uuid,
    key: KeyPair,
    /// X.509 in DER.
    certificate: Vec<u8>,
    session: Session,
}

/// A running Server with a proof, the Agents that joined it, and each secret that its log must not have.
struct Site {
    infra: Infra,
    browser: Browser,
    proof: NewProof,
    authority: Vec<u8>,
    secrets: Vec<String>,
}

impl Site {
    async fn start(test: &str) -> TestResult<Self> {
        let infra = Infra::start(test).await?;
        let password = infra.set_password()?;
        let mut browser = signed_in_browser(&infra, &password).await?;
        let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
        let mut secrets = secrets(&[&password], &[&browser]);
        secrets.extend(proof.secrets());
        Ok(Self {
            authority: machines::authority(&infra).await?,
            infra,
            browser,
            proof,
            secrets,
        })
    }

    /// An Agent that joined and sent its first report, so that the Server has no work for it.
    async fn join(&mut self, name: &str) -> TestResult<Agent> {
        self.join_on(name, None).await
    }

    /// The same on a Machine with this hardware ID.
    async fn join_on(&mut self, name: &str, hardware_id: Option<&str>) -> TestResult<Agent> {
        let agent = self.join_only_on(name, hardware_id).await?;
        let report = report::good(&agent).to_string();
        let shown = agent.shown()?;
        let answer = self.ask(Some(&shown), ["POST", REPORT], &report).await?;
        assert_eq!((answer.status, answer.json()?), (200, json!({})));
        self.wait_for_evaluations().await?;
        Ok(agent)
    }

    /// The evaluation of a report comes after its answer. Without this, its rows look like a change by the next request.
    async fn wait_for_evaluations(&self) -> TestResult {
        let begin = Instant::now();
        while self.infra.database.number(NOT_EVALUATED).await? > 0 {
            assert!(begin.elapsed() < EVALUATION_LIMIT, "no evaluation");
            sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    }

    /// An Agent that joined and opened its session.
    async fn join_only(&mut self, name: &str) -> TestResult<Agent> {
        self.join_only_on(name, None).await
    }

    async fn join_only_on(&mut self, name: &str, hardware_id: Option<&str>) -> TestResult<Agent> {
        let token = &self.proof.token;
        let (agent, joined) = machines::join_on(&self.infra, token, name, hardware_id).await?;
        self.secrets.extend(agent.secrets());
        self.secrets
            .extend(hardware_id.map(str::to_ascii_lowercase));
        self.keep_secret(&joined.certificate);
        let PretendAgent { key, .. } = agent;
        let identity = sqlx::query_scalar(IDENTITY).bind(joined.machine_id);
        let agent = Agent {
            machine_id: joined.machine_id,
            identity: identity.fetch_one(&self.infra.database.pool).await?,
            key,
            certificate: joined.certificate,
            session: Session::new(),
        };
        // NOTE: `sessions.rs` checks this answer. Without the session, each later request here fails with `session_unknown`.
        self.open(&agent.shown()?).await?;
        Ok(agent)
    }

    /// The log must not have this certificate, also not a whole line of its PEM text.
    fn keep_secret(&mut self, certificate: &[u8]) {
        let text = STANDARD.encode(certificate);
        let (lines, _) = text.as_bytes().as_chunks::<64>();
        let lines = lines.iter().map(|line| String::from_utf8_lossy(line));
        self.secrets.extend(lines.map(Into::into));
        self.secrets.extend(forms_in_a_log(certificate));
    }

    async fn connect(&self, shown: Option<&Shown>) -> TestResult<Connection> {
        let stream = TcpStream::connect(&self.infra.agent_port).await?;
        let shown = shown.map(|shown| &shown.certificate);
        shake_hands_with(stream, settings(&self.authority, shown)?).await
    }

    /// Sends a request and does not wait for its answer.
    async fn begin(
        &self,
        shown: Option<&Shown>,
        [method, path]: [&str; 2],
        body: &str,
    ) -> TestResult<Connection> {
        let mut stream = self.connect(shown).await?;
        let head = head(method, path, body.len());
        // A Server that refuses the certificate can end the connection before this. The next read shows it.
        let _ = stream.write_all((head + body).as_bytes()).await;
        let _ = stream.flush().await;
        Ok(stream)
    }

    /// Asks for work as an Agent of version 1 does.
    async fn begin_work(&self, shown: &Shown) -> TestResult<Connection> {
        self.begin(Some(shown), ["POST", WORK], &shown.body()).await
    }

    /// The whole text that came for this request, which is empty when the Server ended the connection without one.
    async fn say(
        &self,
        shown: Option<&Shown>,
        request: [&str; 2],
        body: &str,
    ) -> TestResult<String> {
        said(self.begin(shown, request, body).await?).await
    }

    async fn ask(
        &self,
        shown: Option<&Shown>,
        request: [&str; 2],
        body: &str,
    ) -> TestResult<Answer> {
        Answer::read(&self.say(shown, request, body).await?)
    }

    /// The answer to a request whose body never comes. It must come at once.
    async fn ask_without_body(&self, shown: &Shown, path: &str) -> TestResult<Answer> {
        let begin = Instant::now();
        let mut stream = self.connect(Some(shown)).await?;
        let head = head("POST", path, 1000);
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        let answer = Answer::read(&said(stream).await?)?;
        assert!(begin.elapsed() < AT_ONCE, "{path} waited for the body");
        Ok(answer)
    }

    /// The status and the code of a request in version 1 that the Server refuses.
    async fn refusal(&self, shown: &Shown, path: &str) -> TestResult<(u16, String)> {
        let answer = self.ask(Some(shown), ["POST", path], &shown.body()).await?;
        Ok(refusal(&answer))
    }

    async fn stop(self) -> TestResult {
        self.infra
            .stop_without_a_secret_in_the_log(&self.secrets)
            .await
    }
}

fn head(method: &str, path: &str, length: usize) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {SERVER_NAME}\r\nContent-Type: application/json\r\n\
         Content-Length: {length}\r\n\r\n"
    )
}

/// Reads until the Server ends the connection. A refused handshake and a reset are an end too.
async fn said(mut stream: Connection) -> TestResult<String> {
    let mut said = Vec::new();
    let _ = timeout(ANSWER_LIMIT, stream.read_to_end(&mut said)).await?;
    Ok(String::from_utf8(said)?)
}

/// Fails when the Server answers or ends one of the connections in this time.
async fn assert_held(
    streams: impl IntoIterator<Item = &mut Connection>,
    time: Duration,
) -> TestResult {
    let mut time = time;
    let mut count = 0;
    for stream in streams {
        let read = timeout(time, stream.read_u8()).await;
        assert!(read.is_err(), "connection {count} did not wait");
        // The first one used the time, and an end of the others is there already.
        time = Duration::from_millis(20);
        count += 1;
    }
    assert!(count > 0, "no connection");
    Ok(())
}

/// The good answer to a request for work, which has only these two fields.
fn assert_no_work(answer: &Answer, is_renewal_due: bool) -> TestResult {
    let expected = json!({"operation": null, "is_renewal_due": is_renewal_due});
    assert_eq!((answer.status, answer.json()?), (200, expected));
    Ok(())
}

/// The certificate of a good answer to a renewal, in DER.
fn renewed(answer: &Answer) -> TestResult<Vec<u8>> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    assert_eq!(answer.status, 200, "{answer:?}");
    let body: Value = answer.json()?;
    let fields: Vec<_> = body.as_object().into_iter().flatten().collect();
    let names: Vec<_> = fields.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["certificate"], "the fields of a renewal");
    let pem = body["certificate"].as_str().ok_or("no text")?;
    Ok(CertificateDer::from_pem_slice(pem.as_bytes())?.to_vec())
}
