//! What a line of Grype means: a match, an advisory with several CVEs, an alert, and an answer that Infra does not know.

use serde_json::{Value, json};

use super::*;

fn read_lines(lines: &[Value]) -> Result<Vec<Vec<Vulnerability>>, &'static str> {
    let text: Vec<_> = lines.iter().map(Value::to_string).collect();
    read(text.join("\n").as_bytes(), 3).map(|found| found.of_packages)
}

#[test]
fn only_the_alert_of_an_ended_release_counts() {
    let of = |said: &str| read(said.as_bytes(), 1).unwrap();
    let line = r#"["0", "CVE-1", "High", [], "fixed", ["1"], [], []]"#;
    for (said, is_release_ended, number) in [
        ("", false, 0),
        ("\n", false, 0),
        (line, false, 1),
        ("\"distro-eol\"\n\"distro-eol\"\n", true, 0),
        (&format!("{line}\n\"distro-eol\"\n"), true, 1),
        ("\"distro-disabled\"\n", false, 0),
    ] {
        let found = of(said);
        assert_eq!(found.is_release_ended, is_release_ended, "{said}");
        assert_eq!(found.of_packages[0].len(), number, "{said}");
    }
}

#[test]
fn a_saved_list_can_be_read_again() {
    for saved in [
        json!({"id": "CVE-1", "severity": "Unknown", "fix": "unknown"}),
        json!({"id": "CVE-2", "severity": "High", "score": 8.1, "fix": "wont-fix", "fixed_in": ["1.2"],
            "is_exploited": true}),
    ] {
        let one: Vulnerability = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(json!(one), saved);
    }
}

#[test]
fn each_match_belongs_to_its_package() {
    let found = read_lines(&[
        json!([
            "2",
            "CVE-2",
            "High",
            [7.5, 8.1],
            "fixed",
            ["1.2"],
            ["CVE-2"],
            [["CVE-2", [9.8]]]
        ]),
        json!(["0", "CVE-1", "", [], "", null, [], [["CVE-1", [4.0, 5.5]]]]),
        json!(["2", "CVE-1", "Negligible", [0], "wont-fix", [], [], []]),
    ]);
    let found = found.unwrap();
    let expected = json!([
        [{"id": "CVE-1", "severity": "Unknown", "score": 5.5, "fix": "unknown"}],
        [],
        [
            {"id": "CVE-1", "severity": "Negligible", "fix": "wont-fix"},
            {"id": "CVE-2", "severity": "High", "score": 8.1, "fix": "fixed", "fixed_in": ["1.2"], "is_exploited": true},
        ],
    ]);
    assert_eq!(json!(found), expected);
}

#[test]
fn an_advisory_gives_one_entry_for_each_of_its_cves() {
    let related = json!([["CVE-1", [5.0]], ["CVE-2", [9.0]]]);
    let found = read_lines(&[
        json!([
            "0",
            "ALAS2023-2",
            "Medium",
            [],
            "fixed",
            ["1.10"],
            ["CVE-2"],
            related
        ]),
        json!([
            "0",
            "ALAS2023-1",
            "High",
            [],
            "fixed",
            ["1.9"],
            [],
            [["CVE-1", [5.0]]]
        ]),
        json!(["0", "ALAS2023-3", "Low", [], "fixed", ["1.3"], [], []]),
    ]);
    let expected = json!([
        {"id": "ALAS2023-3", "severity": "Low", "fix": "fixed", "fixed_in": ["1.3"]},
        // Both fixes stay, because only the last of them repairs all of it.
        {"id": "CVE-1", "severity": "High", "score": 5.0, "fix": "fixed", "fixed_in": ["1.10", "1.9"]},
        {"id": "CVE-2", "severity": "Medium", "score": 9.0, "fix": "fixed", "fixed_in": ["1.10"], "is_exploited": true},
    ]);
    assert_eq!(json!(found.unwrap()[0]), expected);
}

/// In each order, because Grype can say them in each one.
#[test]
fn two_advisories_for_one_cve_give_the_worst_of_both() {
    let related = |score: f64| json!([["CVE-1", [score]]]);
    let one = json!([
        "0",
        "A-1",
        "Low",
        [],
        "fixed",
        ["1.2"],
        ["CVE-1"],
        related(4.0)
    ]);
    let other = json!(["0", "A-2", "High", [], "not-fixed", [], [], related(7.0)]);
    let expected = json!([{"id": "CVE-1", "severity": "High", "score": 7.0, "fix": "not-fixed",
        "fixed_in": ["1.2"], "is_exploited": true}]);
    for lines in [[one.clone(), other.clone()], [other, one]] {
        assert_eq!(json!(read_lines(&lines).unwrap()[0]), expected);
    }
}

#[test]
fn an_answer_that_infra_does_not_know_fails() {
    let good = json!(["0", "CVE-1", "High", [], "fixed", [], [], []]);
    assert!(read_lines(std::slice::from_ref(&good)).is_ok());
    for (place, bad) in [
        (0, json!("3")),
        (0, json!("-1")),
        (0, json!("a")),
        (2, json!("Severe")),
        (2, json!("high")),
        (4, json!("maybe")),
        (5, json!("1.2")),
        (7, json!(null)),
    ] {
        let mut line = good.clone();
        line[place] = bad.clone();
        assert!(read_lines(&[line]).is_err(), "{place} {bad}");
    }
    assert!(read(b"[\"0\", \"CVE-1\"", 1).is_err(), "a part of a line");
}
