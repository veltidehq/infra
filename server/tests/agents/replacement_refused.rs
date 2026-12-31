//! An answer about a reinstalled Machine that changes nothing: a closed question, an unknown Machine, no right, and a database
//! that saves only a part.

use serde_json::json;
use uuid::Uuid;

use super::ending::{End, JOINED, OLD_SIGN_IN, REMOVED};
use super::replacement_answers::{CONTINUED, DECLINED, Decision};
use super::session::done;
use super::{RENEWAL, Site};
use crate::history::entries;
use crate::history::saved_together::{COMMIT_FAILS, ENTRY_FAILS, ENTRY_IS_LOST, LOSS, REFUSAL};
use crate::{ROWS, TestResult, refusal, refused};

#[tokio::test]
async fn container_a_closed_question_takes_no_yes() -> TestResult {
    let mut site = Site::start("no_open_question").await?;
    let mut cases = Vec::new();
    let (old, new) = site.reinstalled("web-01").await?;
    site.answer(&new, Decision::No).await?;
    cases.push(("after No", new, old.machine_id));
    let (old, new) = site.reinstalled("web-02").await?;
    site.end(End::Remove, &old).await?;
    cases.push(("the old one is removed", new, old.machine_id));
    let (old, new) = site.reinstalled("web-03").await?;
    site.end(End::Revoke, &new).await?;
    cases.push(("the new Agent is revoked", new, old.machine_id));
    let (old, new) = site.reinstalled("web-04").await?;
    site.make_conflict(&new).await?;
    cases.push(("two new Agents", new, old.machine_id));
    let (old, new) = site.reinstalled("web-05").await?;
    let own = new.machine_id;
    // The person saw a question about another Machine, and the answer must not reach this one.
    cases.push(("no question on the old one", old, own));
    let [other, nobody] = [site.join("web-05").await?.machine_id, Uuid::now_v7()];
    let (old, new) = (cases[0].2, new);
    for (name, machine) in [
        ("another Machine", other),
        ("nobody", nobody),
        ("itself", own),
        ("the old one of another question", old),
    ] {
        let not_open = refused(409, "replacement_not_open");
        let decision = Decision::Yes(machine);
        let answer = site.decide(&own.to_string(), decision).await?;
        assert_eq!(refusal(&answer), not_open, "{name}");
    }
    assert!(site.question(&new).await?.is_some(), "still open");

    let rows = site.infra.database.text(ROWS).await?;
    for (name, new, old) in &cases {
        let id = new.machine_id.to_string();
        let answer = site.decide(&id, Decision::Yes(*old)).await?;
        let not_open = refused(409, "replacement_not_open");
        assert_eq!(refusal(&answer), not_open, "{name}");
        let is_same = site.infra.database.text(ROWS).await? == rows;
        assert!(is_same, "{name}: a row changed");
    }
    // The control: the same question takes the correct answer.
    let about = site.question(&new).await?.ok_or("no question")?;
    site.answer(&new, Decision::Yes(about)).await?;
    site.stop().await
}

/// Else another takeover could give the Machine an open identity, and with it the question again.
#[tokio::test]
async fn container_a_closed_question_takes_one_no() -> TestResult {
    let mut site = Site::start("no_when_closed").await?;
    let (old, after_removal) = site.reinstalled("web-01").await?;
    site.end(End::Remove, &old).await?;
    let (_, after_revocation) = site.reinstalled("web-02").await?;
    site.end(End::Revoke, &after_revocation).await?;
    let (_, in_conflict) = site.reinstalled("web-03").await?;
    site.make_conflict(&in_conflict).await?;
    for new in [&after_removal, &after_revocation, &in_conflict] {
        assert_eq!(site.question(new).await?, None);
        let mut expected = site.entries_of(new).await?;
        expected.push(DECLINED.to_owned());
        for _ in 0..2 {
            site.answer(new, Decision::No).await?;
            assert_eq!(site.entries_of(new).await?, expected);
        }
    }
    site.stop().await
}

#[tokio::test]
async fn container_only_a_new_machine_of_the_list_takes_an_answer() -> TestResult {
    let mut site = Site::start("unknown_answer").await?;
    let (old, new) = site.reinstalled("web-09").await?;
    let (other, removed) = site.reinstalled("web-10").await?;
    site.end(End::Remove, &removed).await?;
    assert_eq!(site.entries_of(&removed).await?, [JOINED, REMOVED]);
    let rows = site.infra.database.text(ROWS).await?;
    let nobody = Uuid::now_v7().to_string();
    // The ID of the identity is not the one of the Machine.
    let identity = new.identity.to_string();
    let not_found = refused(404, "not_found");
    for id in [&nobody, &identity, "no-id", "1", "%00", "%FF"] {
        for decision in [Decision::Yes(old.machine_id), Decision::No] {
            let answer = site.decide(id, decision).await?;
            assert_eq!(refusal(&answer), not_found, "{decision:?} {id}");
        }
    }
    let id = removed.machine_id.to_string();
    for decision in [
        Decision::Yes(other.machine_id),
        Decision::Yes(removed.machine_id),
        Decision::No,
    ] {
        let answer = site.decide(&id, decision).await?;
        assert_eq!(refusal(&answer), not_found, "{decision:?} after Remove");
    }
    // A Yes that Infra cannot read.
    let path = format!("/api/v1/machines/{}/replacement", new.machine_id);
    for body in [
        "",
        "{}",
        "[]",
        r#"{"machine_id": 7}"#,
        r#"{"machine_id": "no-id"}"#,
    ] {
        let answer = site.browser.send_json("POST", &path, body).await?;
        assert_eq!(refusal(&answer), refused(400, "invalid_request"), "{body}");
    }
    let is_same = site.infra.database.text(ROWS).await? == rows;
    assert!(is_same, "a row changed");
    site.stop().await
}

#[tokio::test]
async fn container_nobody_else_answers_the_question() -> TestResult {
    let mut site = Site::start("no_right_to_answer").await?;
    let (old, new) = site.reinstalled("web-09").await?;
    let path = format!("/api/v1/machines/{}/replacement", new.machine_id);
    let body = json!({"machine_id": old.machine_id.to_string()}).to_string();
    let own = site.infra.url.clone();
    let mut expected = entries(&site.infra).await?;
    for (method, action) in [
        ("POST", "record_continued"),
        ("DELETE", "replacement_declined"),
    ] {
        let content = (method == "POST").then_some(("application/json", body.as_str()));
        let mut stranger = site.infra.browser();
        let answer = stranger.send_body(method, &path, &[&own], content).await?;
        assert_eq!(refusal(&answer), refused(401, "signed_out"), "{method}");
        expected.push(format!("{action} not_signed_in refused signed_out"));
        // Another site can use the session of the person, and only the origin shows it.
        let evil = ["https://evil.example"];
        let answer = site
            .browser
            .send_body(method, &path, &evil, content)
            .await?;
        assert_eq!(refusal(&answer), refused(403, "wrong_origin"), "{method}");
        expected.push(format!("{action} not_signed_in refused wrong_origin"));
    }
    assert_eq!(entries(&site.infra).await?, expected);
    assert_eq!(site.question(&new).await?, Some(old.machine_id));
    site.assert_works(&old, "after the refusals").await?;
    // The control: the same request works for the person, also a long time after the sign-in.
    site.infra.database.change(OLD_SIGN_IN).await?;
    site.continue_record(&new, &old).await?;
    let (_, new) = site.reinstalled("web-10").await?;
    site.answer(&new, Decision::No).await?;
    site.stop().await
}

#[tokio::test]
async fn container_an_answer_and_its_entry_are_saved_together() -> TestResult {
    let mut site = Site::start("answer_and_entry").await?;
    let (old, new) = site.reinstalled("web-09").await?;
    let (_, other) = site.reinstalled("web-10").await?;
    assert_eq!(site.send_new_facts(&new).await?.status, 200);
    site.wait_for_evaluations().await?;
    let pool = site.infra.database.pool.clone();
    for function in [REFUSAL, LOSS] {
        sqlx::raw_sql(function).execute(&pool).await?;
    }
    let rows = site.infra.database.text(ROWS).await?;
    let answers = [
        (&new, Decision::Yes(old.machine_id)),
        (&other, Decision::No),
    ];
    for (new, decision) in answers {
        for planted in [ENTRY_FAILS, ENTRY_IS_LOST, COMMIT_FAILS] {
            let name = planted.name;
            sqlx::raw_sql(planted.plant).execute(&pool).await?;
            let answer = site.decide(&new.machine_id.to_string(), decision).await?;
            let not_ready = refused(503, "not_ready");
            assert_eq!(refusal(&answer), not_ready, "{decision:?}: {name}");
            let is_same = site.infra.database.text(ROWS).await? == rows;
            assert!(is_same, "{decision:?}: {name}: a row changed");
            sqlx::raw_sql(planted.remove).execute(&pool).await?;
        }
    }
    let outcome = site.outcome(&old, &old.session, RENEWAL).await?;
    assert_eq!(outcome, done(), "the old Agent after a Yes that failed");
    // Without a planted failure both pass, so each failure above had that cause.
    for (new, decision) in answers {
        site.answer(new, decision).await?;
    }
    assert_eq!(site.entries_of(&old).await?, [JOINED, CONTINUED]);
    assert_eq!(site.entries_of(&other).await?, [JOINED, DECLINED]);
    site.stop().await
}
