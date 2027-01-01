//! Joining: the identity of the Server, and the proofs with which a new Agent can join.

mod identity;
mod list;
mod lost_authority;
mod proofs;
mod withdrawal;

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

use crate::running_infra::{Answer, Browser, Database, Infra};
use crate::{TestResult, forms_in_a_log, refusal};

pub const PROOFS: &str = "/api/v1/join-proofs";
pub const IDENTITY_CREATED: &str = "server_identity_created infra done";
pub const CREATED: &str = "join_proof_created local_account done";
const WITHDRAWN: &str = "join_proof_withdrawn local_account done";
const PROOF_ROWS: &str = "SELECT count(*) FROM machines.join_proofs";
/// What the join does for each Machine that uses the proof.
const THREE_MACHINES: &str = "UPDATE machines.join_proofs SET machine_count = 3 WHERE id = $1";
/// A time by the clock of the database, as the form sends it: RFC 3339 in UTC with seconds.
const END: &str = "SELECT to_char(now() AT TIME ZONE 'UTC' + $1::interval, \
    'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";
const TABLES: &str = "SELECT format('%I.%I', schemaname, tablename) FROM pg_tables
    WHERE schemaname NOT IN ('pg_catalog', 'information_schema', 'test_guard', 'river') ORDER BY 1";

/// The address of an operation of the contract, with a new UUID for each parameter.
/// A test of a refusal uses it, because each refusal comes before Infra looks for the row.
pub fn address_of(path: &str) -> String {
    let id = Uuid::now_v7().to_string();
    let address = path.replace("{id}", &id).replace("{acceptance}", &id);
    assert!(!address.contains('{'), "this test has no value for {path}");
    address
}

/// The end date that is `interval` after this moment, for example `7 days` or `-1 second`.
async fn end_in(database: &Database, interval: &str) -> TestResult<String> {
    let end = sqlx::query_scalar(END).bind(interval);
    Ok(end.fetch_one(&database.pool).await?)
}

/// What the form sends.
async fn create(browser: &mut Browser, expires_at: &str) -> TestResult<Answer> {
    let body = json!({ "expires_at": expires_at }).to_string();
    browser.send_json("POST", PROOFS, &body).await
}

pub async fn withdraw(browser: &mut Browser, infra: &Infra, id: Uuid) -> TestResult<Answer> {
    let path = format!("{PROOFS}/{id}");
    browser.send("DELETE", &path, &[&infra.url]).await
}

/// The status and the code of an answer of Create.
/// NOTE: never the body of a success, because it has the proof.
fn create_refusal(answer: &Answer) -> (u16, String) {
    if (200..300).contains(&answer.status) {
        return (answer.status, "a proof".to_owned());
    }
    refusal(answer)
}

/// A proof as the answer of Create has it. No other place has `token` and `secret`.
pub struct NewProof {
    pub id: Uuid,
    /// What the list shows of this proof.
    join_proof: Value,
    pub token: String,
    pub fingerprint: String,
    /// The last part of the proof. The database has only its SHA-256.
    secret: String,
}

impl NewProof {
    /// Reads the answer of Create. NOTE: no message shows the body, because it has the proof.
    fn read(answer: &Answer) -> TestResult<Self> {
        if answer.status != 201 {
            let (status, code) = create_refusal(answer);
            return Err(format!("Create answered {status} {code}").into());
        }
        let body = answer.json().map_err(|_| "Create answered no JSON")?;
        let fields: Vec<_> = body.as_object().into_iter().flatten().collect();
        let names = fields.iter().map(|(name, _)| name.as_str());
        // One test asks for the address, so that a Server without it fails that test and not each one with a proof.
        let names: Vec<_> = names.filter(|name| *name != "agent_address").collect();
        if names != ["join_proof", "token"] {
            return Err(format!("Create answered the fields {names:?}").into());
        }
        let token = body["token"].as_str().ok_or("the proof is no text")?;
        let parts: Vec<_> = token.split('.').collect();
        let &[word, fingerprint, secret] = &parts[..] else {
            return Err(format!("the proof has {} parts", parts.len()).into());
        };
        assert_eq!(word, "infra-agent", "the first part names the kind");
        let id = body["join_proof"]["id"].as_str().ok_or("no ID")?;
        Ok(Self {
            id: id.parse()?,
            join_proof: body["join_proof"].clone(),
            token: token.to_owned(),
            fingerprint: fingerprint.to_owned(),
            secret: secret.to_owned(),
        })
    }

    /// The SHA-256 of the 43 signs of the secret, which is all that the database keeps.
    fn hash(&self) -> Vec<u8> {
        let hash = digest::digest(&digest::SHA256, self.secret.as_bytes());
        hash.as_ref().to_vec()
    }

    /// Each form in which a row or an answer can have the proof itself. Not its hash.
    pub fn plain_forms(&self) -> Vec<String> {
        let bytes = URL_SAFE_NO_PAD.decode(&self.secret).unwrap_or_default();
        let mut forms = vec![self.token.clone(), self.secret.clone()];
        forms.extend(forms_in_a_log(&bytes));
        forms.extend(forms_in_a_log(self.secret.as_bytes()));
        forms
    }

    /// Each form in which a log can have the proof or its hash.
    pub fn secrets(&self) -> Vec<String> {
        let mut forms = self.plain_forms();
        forms.extend(forms_in_a_log(&self.hash()));
        forms
    }
}

/// A new proof that ends `interval` after this moment.
pub async fn new_proof(
    browser: &mut Browser,
    database: &Database,
    interval: &str,
) -> TestResult<NewProof> {
    let end = end_in(database, interval).await?;
    NewProof::read(&create(browser, &end).await?)
}

/// What `GET /api/v1/join-proofs` gives: each proof of the list, in its order.
async fn list(browser: &mut Browser) -> TestResult<Vec<Value>> {
    let answer = browser.get(PROOFS).await?;
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    let body = answer.json()?;
    let fields: Vec<_> = body.as_object().into_iter().flatten().collect();
    let names: Vec<_> = fields.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["join_proofs"], "the fields of the list");
    let proofs = body["join_proofs"].as_array().ok_or("no list")?;
    Ok(proofs.clone())
}

/// Each row of each table as text, with each `bytea` in hexadecimal digits.
pub async fn each_row(database: &Database) -> TestResult<String> {
    let tables: Vec<String> = sqlx::query_scalar(TABLES).fetch_all(&database.pool).await?;
    let mut rows = String::new();
    for table in tables {
        let question =
            format!("SELECT coalesce(string_agg(one::text, ' '), '') FROM {table} AS one");
        let question = sqlx::query_scalar(AssertSqlSafe(question));
        let text: String = question.fetch_one(&database.pool).await?;
        rows += &text;
    }
    Ok(rows)
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
