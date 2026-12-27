//! The proofs to join. Only the answer of `create` has a proof; the database has the SHA-256 of its secret.

use aws_lc_rs::{digest, rand};
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::fmt::temporal::Pieces;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::identity::fingerprint;
use super::{Error, in_time};
use crate::history::{self, Action, Outcome, Person};

/// The first part of a proof, which names the kind that can use it.
const WORD: &str = "infra-agent";
const LONGEST_MICROSECONDS: i64 = 365 * 24 * 60 * 60 * 1_000_000;

/// `$1` is an instant in microseconds since 1970, because PostgreSQL has no time for each one that a request can name.
const IS_PERMITTED: &str = "SELECT $1 > moment.now AND $1 <= moment.now + $2
    FROM (SELECT (extract(epoch FROM now()) * 1000000)::bigint AS now) AS moment";
const INSERT: &str = "INSERT INTO machines.join_proofs (id, secret_hash, expires_at)
    VALUES ($1, $2, 'epoch'::timestamptz + $3 * interval '1 microsecond')";
/// `$1` is the ID of one proof, or NULL for the list: each valid one, then each one that ended in the last 30 days.
const PROOFS: &str = "SELECT proof.id::text AS id,
        to_char(proof.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at,
        to_char(proof.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS expires_at,
        to_char(proof.withdrawn_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS withdrawn_at,
        state.is_valid, proof.machine_count
    FROM machines.join_proofs AS proof
    CROSS JOIN LATERAL (SELECT least(proof.withdrawn_at, proof.expires_at) AS ends_at,
        proof.withdrawn_at IS NULL AND proof.expires_at > now() AS is_valid) AS state
    WHERE proof.id = $1
        OR ($1 IS NULL AND (state.is_valid OR state.ends_at > now() - interval '30 days'))
    ORDER BY state.is_valid DESC, CASE WHEN state.is_valid THEN state.ends_at END,
        state.ends_at DESC, proof.id";
const WITHDRAW: &str = "UPDATE machines.join_proofs SET withdrawn_at = now()
    WHERE id = $1 AND withdrawn_at IS NULL AND expires_at > now()";
const IS_PROOF: &str = "SELECT EXISTS (SELECT FROM machines.join_proofs WHERE id = $1)";

/// Who can join with a proof. The proof itself begins with the same word.
#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    #[default]
    Agent,
}

#[derive(FromRow, Serialize)]
struct JoinProof {
    id: String,
    #[sqlx(skip)]
    kind: Kind,
    created_at: String,
    expires_at: String,
    withdrawn_at: Option<String>,
    is_valid: bool,
    machine_count: i32,
}

#[derive(Serialize)]
pub struct JoinProofList {
    join_proofs: Vec<JoinProof>,
}

/// NOTE: no `Debug`, so that no log can have the token.
#[derive(Serialize)]
pub struct CreatedJoinProof {
    join_proof: JoinProof,
    token: String,
    /// Where an Agent uses it.
    agent_address: String,
}

/// The host and the port in the command that joins a Machine, from the settings.
#[derive(Clone)]
pub struct AgentAddress(pub String);

/// NOTE: an enum, because a struct with this one field also accepts the body `["2026-01-01T00:00:00Z"]`.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewJoinProof {
    ExpiresAt(String),
}

/// The instant of a date and a time with `Z` or an offset, in microseconds since 1970.
fn read_end(text: &str) -> Result<i64, Error> {
    let pieces = Pieces::parse(text).map_err(|_| Error::InvalidRequest)?;
    let time = pieces.time().ok_or(Error::InvalidRequest)?;
    let offset = pieces.to_numeric_offset().ok_or(Error::InvalidRequest)?;
    let end = offset.to_timestamp(pieces.date().to_datetime(time));
    // Only an instant at the end of the calendar has no timestamp.
    Ok(end.map_err(|_| Error::EndNotPermitted)?.as_microsecond())
}

/// 256 random bits as 43 signs.
fn new_secret() -> Result<String, Error> {
    let mut secret = [0; 32];
    rand::fill(&mut secret).map_err(|_| Error::Random)?;
    Ok(URL_SAFE_NO_PAD.encode(secret))
}

/// The SHA-256 of the 43 signs, not of the bytes that they stand for.
fn hash(secret: &str) -> Vec<u8> {
    let hash = digest::digest(&digest::SHA256, secret.as_bytes());
    hash.as_ref().to_vec()
}

/// The proof itself, as an Agent gets it.
fn token(fingerprint: &str, secret: &str) -> String {
    format!("{WORD}.{fingerprint}.{secret}")
}

/// The hash of the secret in a proof that a request has. `None` when the text has not the form of `token`.
pub fn read(proof: &str) -> Option<Vec<u8>> {
    let mut parts = proof.split('.');
    let (word, fingerprint, secret) = (parts.next()?, parts.next()?, parts.next()?);
    let has_256_bits = |part: &str| {
        let bytes = URL_SAFE_NO_PAD.decode(part);
        bytes.is_ok_and(|bytes| bytes.len() == 32)
    };
    let is_proof =
        word == WORD && parts.next().is_none() && has_256_bits(fingerprint) && has_256_bits(secret);
    is_proof.then(|| hash(secret))
}

pub async fn list(State(pool): State<PgPool>) -> Result<Json<JoinProofList>, Error> {
    let read = async {
        let proofs = sqlx::query_as(PROOFS).bind(None::<Uuid>).fetch_all(&pool);
        Ok(proofs.await?)
    };
    let join_proofs = in_time(read).await?;
    Ok(Json(JoinProofList { join_proofs }))
}

pub async fn create(
    State(pool): State<PgPool>,
    Extension(person): Extension<Person>,
    Extension(AgentAddress(agent_address)): Extension<AgentAddress>,
    body: Result<Json<NewJoinProof>, JsonRejection>,
) -> Result<(StatusCode, Json<CreatedJoinProof>), Error> {
    let Json(NewJoinProof::ExpiresAt(end)) = body.map_err(|_| Error::InvalidRequest)?;
    let end = read_end(&end)?;
    let created = in_time(save(&pool, person, end, agent_address)).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn save(
    pool: &PgPool,
    person: Person,
    end: i64,
    agent_address: String,
) -> Result<CreatedJoinProof, Error> {
    let mut transaction = pool.begin().await?;
    let is_permitted = sqlx::query_scalar(IS_PERMITTED)
        .bind(end)
        .bind(LONGEST_MICROSECONDS);
    if !is_permitted.fetch_one(&mut *transaction).await? {
        return Err(Error::EndNotPermitted);
    }
    let fingerprint = fingerprint(&mut transaction).await?;
    let (id, secret) = (Uuid::now_v7(), new_secret()?);
    sqlx::query(INSERT)
        .bind(id)
        .bind(hash(&secret))
        .bind(end)
        .execute(&mut *transaction)
        .await?;
    let join_proof = sqlx::query_as(PROOFS).bind(id);
    let join_proof = join_proof.fetch_one(&mut *transaction).await?;
    record(&mut transaction, Action::JoinProofCreated, person).await?;
    transaction.commit().await?;
    let token = token(&fingerprint, &secret);
    Ok(CreatedJoinProof {
        join_proof,
        token,
        agent_address,
    })
}

pub async fn withdraw(
    State(pool): State<PgPool>,
    Extension(person): Extension<Person>,
    id: Result<Path<String>, PathRejection>,
) -> Result<StatusCode, Error> {
    let Path(id) = id.map_err(|_| Error::InvalidRequest)?;
    let id = Uuid::parse_str(&id).map_err(|_| Error::InvalidRequest)?;
    in_time(end(&pool, person, id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Without a changed row, the proof ended before, and nothing changes any more.
async fn end(pool: &PgPool, person: Person, id: Uuid) -> Result<(), Error> {
    let mut transaction = pool.begin().await?;
    let withdrawn = sqlx::query(WITHDRAW).bind(id);
    if withdrawn.execute(&mut *transaction).await?.rows_affected() > 0 {
        record(&mut transaction, Action::JoinProofWithdrawn, person).await?;
        return Ok(transaction.commit().await?);
    }
    let is_proof = sqlx::query_scalar(IS_PROOF).bind(id);
    if is_proof.fetch_one(&mut *transaction).await? {
        Ok(())
    } else {
        Err(Error::NoProof)
    }
}

async fn record(
    transaction: &mut Transaction<'_, Postgres>,
    action: Action,
    person: Person,
) -> Result<(), Error> {
    Ok(history::record(transaction, action, person, Outcome::Done).await?)
}

/// Each value of each answer for a schema of the contract, for the test that compares the two.
#[cfg(test)]
pub fn answer_examples() -> Vec<(&'static str, serde_json::Value)> {
    let time = || "2026-03-10T09:12:00.000000Z".to_owned();
    let proof = |withdrawn_at: Option<String>| JoinProof {
        id: Uuid::now_v7().to_string(),
        kind: Kind::Agent,
        created_at: time(),
        expires_at: time(),
        is_valid: withdrawn_at.is_none(),
        withdrawn_at,
        machine_count: 3,
    };
    let join_proofs = vec![proof(None), proof(Some(time()))];
    let created = CreatedJoinProof {
        join_proof: proof(None),
        token: "infra-agent.a.b".to_owned(),
        agent_address: "infra.example:8443".to_owned(),
    };
    vec![
        (
            "JoinProofList",
            serde_json::json!(JoinProofList { join_proofs }),
        ),
        ("CreatedJoinProof", serde_json::json!(created)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_end_date_is_one_instant_or_no_request() {
        for (text, expected) in [
            ("1970-01-01T00:00:01Z", 1_000_000),
            ("1970-01-01T13:00:00.000001+13:00", 1),
            ("1969-12-31T19:00:00-05:00", 0),
            // Far away, so the database refuses it as a number and never reads it as a time.
            ("-009999-06-01T00:00:00Z", -377_692_070_400_000_000),
        ] {
            assert_eq!(read_end(text).ok(), Some(expected), "{text}");
        }
        for text in ["9999-12-31T23:59:59Z", "-009999-01-01T00:00:00+23:59"] {
            let end = read_end(text);
            assert!(matches!(end, Err(Error::EndNotPermitted)), "{text}");
        }
        for text in [
            "",
            "tomorrow",
            "2026-03-10",
            "2026-03-10T09:12:00",
            "2026-02-30T09:12:00Z",
            "2026-03-10T09:12:00Z and more",
        ] {
            let end = read_end(text);
            assert!(matches!(end, Err(Error::InvalidRequest)), "{text}");
        }
    }

    #[test]
    fn the_database_gets_the_sha_256_of_a_secret() {
        // The first example of FIPS 180-4.
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let hash: String = hash("abc").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hash, expected);
    }

    #[test]
    fn a_proof_is_the_kind_then_the_fingerprint_then_the_secret() {
        let token = token("the-fingerprint", "the-secret");
        assert_eq!(token, "infra-agent.the-fingerprint.the-secret");
    }

    #[test]
    fn only_the_form_of_a_proof_is_read() {
        let part = "A".repeat(43);
        let good = token(&part, &part);
        assert_eq!(read(&good), Some(hash(&part)));
        // The message gives only the position, because CodeQL refuses a secret in the output of a test too.
        let wrong = [
            String::new(),
            part.clone(),
            format!("{good}A"),
            format!("{good}."),
            format!("{good}\n"),
            format!("{good}="),
            good.replace("infra-agent", "infra-reader"),
            format!("infra-agent.{part}"),
            format!("infra-agent..{part}"),
            // Its last sign has bits that no secret of 256 bits has.
            format!("infra-agent.{part}.{}B", &part[1..]),
        ];
        for (position, bad) in wrong.iter().enumerate() {
            assert!(read(bad).is_none(), "wrong proof {position}");
        }
    }

    #[test]
    fn a_secret_has_256_random_bits() {
        // Each bit that was 1 one time, and each bit that was 0 one time.
        let (mut ones, mut zeros) = ([0_u8; 32], [0_u8; 32]);
        for _ in 0..100 {
            let secret = URL_SAFE_NO_PAD.decode(new_secret().unwrap()).unwrap();
            assert_eq!(secret.len(), 32);
            for (place, byte) in secret.into_iter().enumerate() {
                ones[place] |= byte;
                zeros[place] |= !byte;
            }
        }
        assert_eq!((ones, zeros), ([0xff; 32], [0xff; 32]));
    }
}
