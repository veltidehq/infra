//! A start without the certificate authority: each Machine trusts only the old one, so a new one is good only without Machines.

use uuid::Uuid;

use super::identity::{AUTHORITIES, authority, cause_of};
use super::{IDENTITY_CREATED, PROOF_ROWS, create, create_refusal, end_in, new_proof};
use crate::history::entries;
use crate::machines::join;
use crate::running_infra::{Infra, guard, start_that_stops};
use crate::{TestResult, refused, secrets, signed_in_browser};

const LOSE: &str = "DELETE FROM machines.certificate_authorities";
const RESTORE: &str = "INSERT INTO machines.certificate_authorities (id, certificate, sealed_key)
    VALUES ($1, $2, $3)";

#[tokio::test]
async fn container_a_start_without_its_authority_stops_when_a_machine_exists() -> TestResult {
    let mut infra = Infra::start("lost_authority").await?;
    let password = infra.set_password()?;
    let mut browser = signed_in_browser(&infra, &password).await?;
    let old_proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    let count = async |infra: &Infra| -> TestResult<usize> {
        let entries = entries(infra).await?;
        Ok(entries
            .iter()
            .filter(|one| *one == IDENTITY_CREATED)
            .count())
    };

    // While Infra runs without the row, a proof would have no fingerprint, so there is none.
    infra.database.change(LOSE).await?;
    let end = end_in(&infra.database, "7 days").await?;
    let answer = create(&mut browser, &end).await?;
    assert_eq!(create_refusal(&answer), refused(503, "not_ready"));
    assert_eq!(infra.database.number(PROOF_ROWS).await?, 1);

    // No Machine trusts the first authority yet, also not when a proof has its fingerprint. A stop would have no repair.
    infra.stop_program()?;
    infra.start_again().await?;
    assert_eq!(infra.database.number(AUTHORITIES).await?, 1);
    assert_eq!(count(&infra).await?, 2);

    let proof = new_proof(&mut browser, &infra.database, "7 days").await?;
    assert_ne!(proof.fingerprint, old_proof.fingerprint);
    let (agent, _) = join(&infra, &proof.token, "web-01").await?;
    infra.stop_program()?;
    let (id, certificate, sealed_key): (Uuid, Vec<u8>, Vec<u8>) =
        authority(&infra.database).await?;
    infra.database.change(LOSE).await?;
    let before = entries(&infra).await?;
    let stopped = start_that_stops(&infra.database, &infra.master_key).await?;
    assert_eq!(stopped.code, Some(1), "{}", stopped.log);
    let cause = cause_of(&stopped)?;
    let names_the_repair = cause.contains("certificate authority") && cause.contains("backup");
    assert!(names_the_repair, "{cause}");
    assert_eq!(infra.database.number(AUTHORITIES).await?, 0, "a new one");
    assert_eq!(entries(&infra).await?, before);

    // With its row from a backup, the start passes, so the failure above had that cause.
    let restored = sqlx::query(RESTORE)
        .bind(id)
        .bind(certificate)
        .bind(sealed_key);
    restored.execute(&infra.database.pool).await?;
    infra.start_again().await?;
    assert_eq!(count(&infra).await?, 2);
    guard::check(&infra.database.pool).await?;
    let mut secrets = secrets(&[&password], &[&browser]);
    secrets.extend(old_proof.secrets());
    secrets.extend(proof.secrets());
    secrets.extend(agent.secrets());
    infra.stop_without_a_secret_in_the_log(&secrets).await
}
