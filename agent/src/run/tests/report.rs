//! Tests of the operations: when the Agent sends a report, how it goes on when the Server does not take it, and that it
//! refuses each other operation.
//! NOTE: each report here has the facts of the computer of the test, which the Agent only reads.

use infra_protocol::Report;

use super::*;

pub fn report_is_due(is_renewal_due: bool) -> Answer {
    let body = json!({"operation": "report", "is_renewal_due": is_renewal_due});
    Answer::Text(http(200, &body.to_string()))
}

pub fn arrived() -> Answer {
    Answer::Text(http(200, "{}"))
}

/// The path and the body of a request.
pub fn request(heard: &Heard) -> (String, String) {
    let said = String::from_utf8(heard.said.clone()).unwrap();
    let (head, body) = said.split_once("\r\n\r\n").unwrap();
    let path = head.split(' ').nth(1).unwrap();
    (path.to_owned(), body.to_owned())
}

fn paths(heard: &[Heard]) -> Vec<String> {
    heard.iter().map(|heard| request(heard).0).collect()
}

pub const WORK: &str = "/agent/v1/work";
pub const REPORT: &str = "/agent/v1/report";
pub const RENEWAL: &str = "/agent/v1/renewal";

#[tokio::test]
async fn the_agent_reports_at_once_and_then_asks_for_work_again() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let answers = vec![
        report_is_due(false),
        arrived(),
        work(false),
        report_is_due(false),
        arrived(),
    ];
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let (mut log, lines) = (Log::default(), Lines::default());
    let _follows = lines.follow();
    let mut waits = Vec::new();
    for _ in 0..5 {
        waits.push(agent.step(&mut log).await);
    }
    let zero = Duration::ZERO;
    assert_eq!(waits, [zero, PAUSE, PAUSE, zero, PAUSE]);
    // One line for the first report, and not one for each.
    assert_eq!(lines.count("Infra has a report of this Machine"), 1);
    assert_eq!(lines.count("is connected"), 1);
    lines.assert_has_no_secret(&agent);

    let heard = server.heard.await.unwrap();
    assert_eq!(paths(&heard[1..]), [WORK, REPORT, WORK, WORK, REPORT]);
    let (_, body) = request(&heard[2]);
    let report: Report = infra_protocol::read(body.as_bytes()).unwrap();
    assert!(report.is_permitted());
    assert_eq!(report.machine_id, agent.identity.machine_id);
    assert_eq!(report.agent_version, env!("CARGO_PKG_VERSION"));
}

/// Else an Agent whose report the Server refuses sends one each second: the answer that a report is due is a good one.
#[tokio::test]
async fn the_waits_grow_until_a_report_arrives() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let invalid = || refusal(400, "invalid_request");
    let answers = vec![
        report_is_due(false),
        invalid(),
        report_is_due(false),
        invalid(),
        report_is_due(false),
        refusal(403, "other_machine"),
        report_is_due(false),
        arrived(),
        report_is_due(false),
        invalid(),
        work(false),
    ];
    let count = answers.len();
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    let (mut log, lines) = (Log::default(), Lines::default());
    let _follows = lines.follow();
    let mut states = Vec::new();
    for _ in 0..count {
        let wait = agent.step(&mut log).await;
        states.push((wait, agent.failures));
    }
    let failures: Vec<_> = states.iter().map(|(_, failures)| *failures).collect();
    assert_eq!(failures, [0, 1, 1, 2, 2, 3, 3, 0, 0, 1, 0]);
    for (place, shortest) in [(1, 1), (3, 2), (5, 4), (9, 1)] {
        let wait = states[place].0;
        assert!(wait >= shortest * HALF_A_SECOND, "{place}: {states:?}");
    }
    // One line for each other cause, and the connection works all the time.
    assert_eq!(lines.count("no new report"), 3);
    assert_eq!(lines.count("refused the request (400)"), 2);
    assert_eq!(lines.count("names another Machine"), 1);
    assert_eq!(lines.count("Infra has a report of this Machine"), 1);
    assert_eq!(lines.count("is not connected"), 0);
    lines.assert_has_no_secret(&agent);
}

/// Else a certificate ends because each report fails, or no report comes because each renewal fails.
#[tokio::test]
async fn a_report_and_a_renewal_do_not_wait_for_each_other() {
    let (place, authority, key) = (Place::new(), Authority::new(), new_key());
    let new = authority.agent_certificate(&key);
    let of_another_key = authority.agent_certificate(&new_key());
    let answers = vec![
        report_is_due(true),
        refusal(503, "not_ready"),
        renewal(&of_another_key),
        report_is_due(true),
        arrived(),
        renewal(&new),
    ];
    let count = answers.len();
    let server = start_server(&authority, answers);
    let mut agent = agent(&place, &authority, &key, &server.address).await;
    for _ in 0..count {
        agent.step(&mut Log::default()).await;
    }
    assert!(saved(&place) == new, "no new certificate");
    assert_eq!(agent.next, Next::Work);
    let heard = server.heard.await.unwrap();
    let round = [WORK, REPORT, RENEWAL];
    assert_eq!(paths(&heard[1..]), [round, round].concat());
}

/// This version can only report. It knows the words of the other operations and does none of them.
#[tokio::test]
async fn another_operation_than_a_report_is_refused() {
    for operation in ["update", "reboot", "run_script", "upgrade_agent"] {
        let (place, authority, key) = (Place::new(), Authority::new(), new_key());
        let answer = json!({"operation": operation, "is_renewal_due": true});
        let answer = Answer::Text(http(200, &answer.to_string()));
        let server = start_server(&authority, vec![answer]);
        let mut agent = agent(&place, &authority, &key, &server.address).await;
        let wait = agent.step(&mut Log::default()).await;
        assert!(wait >= HALF_A_SECOND && agent.failures == 1, "{operation}");
        // The Agent does nothing with a refused answer, also not with the rest of it.
        assert_eq!(agent.next, Next::Work, "{operation}");
    }
}
