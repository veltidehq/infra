//! The numbers of Home for planted Machines: each one is the number of its list.

use serde_json::{Value, json};

use super::super::browse_answer::tests::{moment, with_accepted};
use super::*;
use crate::vulndata::Severity;

fn read(answer: Answer) -> Value {
    answer.unwrap().0
}

pub fn answer_examples() -> Vec<(&'static str, Value)> {
    let mut nothing = moment();
    nothing.machines.clear();
    nothing.pairs.clear();
    [moment(), with_accepted(), nothing]
        .iter()
        .map(|moment| ("FindingSummary", read(moment.summary())))
        .collect()
}

#[test]
fn each_number_is_the_one_of_its_list() {
    for moment in [moment(), with_accepted()] {
        let summary = read(moment.summary());
        let list = |filter: Filter| read(moment.by_vulnerability(&Filter { page: 1, ..filter }));
        let main = list(Filter::default());
        for part in ["counts", "accepted_count", "machines"] {
            assert_eq!(summary[part], main[part], "{part}");
        }
        let exploited = list(Filter {
            is_exploited: Some(true),
            ..Filter::default()
        });
        assert_eq!(summary["exploited_count"], exploited["counts"]["findings"]);
        let of_lists: Vec<_> = SEVERITIES
            .iter()
            .map(|severity| {
                let own = list(Filter {
                    severity: Some(*severity),
                    ..Filter::default()
                });
                json!({"severity": word_of(*severity), "finding_count": own["counts"]["findings"]})
            })
            .collect();
        assert_eq!(summary["severities"], json!(of_lists));
        let attention = list(Filter {
            state: ListState::NeedsAttention,
            ..Filter::default()
        });
        assert_eq!(summary["groups"], attention["groups"]);
    }
}

/// `CVE-2024-0` is High on one Machine, Medium on two and Low on two. The exploited one is High too.
#[test]
fn a_finding_counts_with_its_own_severity() {
    let summary = read(moment().summary());
    let number = |severity: Severity| {
        let all = summary["severities"].as_array().unwrap().iter();
        let mut own = all.filter(|one| one["severity"] == word_of(severity));
        own.next().unwrap()["finding_count"].clone()
    };
    assert_eq!(SEVERITIES.map(number), [0, 2, 13, 2, 0, 0]);
    assert_eq!(summary["exploited_count"], 1);
}

#[test]
fn a_parameter_is_refused() {
    let read = |query: &str| {
        let address = format!("/findings/summary{query}").parse().unwrap();
        Query::<NoParameter>::try_from_uri(&address).is_ok()
    };
    assert!(read("") && read("?"));
    assert!(!read("?state=needs_attention"));
}
