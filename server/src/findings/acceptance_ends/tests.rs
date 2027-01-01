//! What an evaluation does with an acceptance: it ends with its Finding, or because the Finding got worse.

use super::super::evaluate::tests::planted::{Machine, OPENSSL, assessed};
use super::*;
use crate::vulndata::Severity;

const ID: &str = "CVE-1";

/// The Findings of a Machine whose only one has these values.
fn with(severity: Severity, is_exploited: bool) -> Findings {
    let mut findings = Machine::default().with(OPENSSL, assessed(&[ID])).before();
    let of_source = findings.get_mut("openssl").unwrap();
    let finding = of_source.findings.get_mut(ID).unwrap();
    (finding.severity, finding.is_exploited) = (severity, is_exploited);
    findings
}

fn ends(steps: &[&Findings]) -> Option<End> {
    end_of(steps, "openssl", ID, true)
}

#[test]
fn only_an_open_finding_keeps_its_acceptance() {
    let open = with(Severity::High, false);
    assert!(now_in(&open, "openssl", ID).is_some());
    assert!(now_in(&open, "openssl", "CVE-2").is_none());
    assert!(now_in(&open, "linux", ID).is_none());
    let closed = super::super::closing::closed(&open, "2026-12-23T00:00:00.000000Z");
    assert!(now_in(&closed, "openssl", ID).is_none());
    // New data closed it, and the report of the same evaluation opened it again.
    for steps in [
        &[&open, &closed][..],
        &[&open, &closed, &open],
        &[&open, &open, &closed],
    ] {
        assert_eq!(ends(steps), Some(End::WithFinding));
        // Also when it is back already.
        assert_eq!(end_of(steps, "openssl", ID, false), Some(End::WithFinding));
    }
    assert_eq!(ends(&[&open, &open, &open]), None);
}

#[test]
fn an_acceptance_ends_when_its_finding_gets_worse() {
    use Severity::{Critical, High, Low, Medium, Unknown};
    let returned = |cause| Some(End::Returned(cause));
    for (old, new, expected) in [
        ((Medium, false), (High, false), returned(Cause::Severity)),
        ((Unknown, false), (Low, false), returned(Cause::Severity)),
        ((High, false), (Medium, false), None),
        ((Low, false), (Unknown, false), None),
        ((High, false), (High, true), returned(Cause::Exploited)),
        ((High, false), (Critical, true), returned(Cause::Exploited)),
        ((High, false), (Low, true), returned(Cause::Exploited)),
        ((High, true), (High, true), None),
        ((High, true), (Critical, true), returned(Cause::Severity)),
        ((High, true), (High, false), None),
    ] {
        let [before, after] = [old, new].map(|(severity, exploited)| with(severity, exploited));
        assert_eq!(ends(&[&before, &after]), expected, "{old:?} {new:?}");
        // The step of the report changes nothing, and the one of the data can be missing.
        assert_eq!(ends(&[&before, &after, &after]), expected);
        assert_eq!(ends(&[&before, &before, &after]), expected);
        // The first reason and its day stay.
        assert_eq!(end_of(&[&before, &after], "openssl", ID, false), None);
    }
}

#[test]
fn another_score_alone_ends_nothing() {
    let before = with(Severity::High, false);
    let mut after = before.clone();
    let finding = after.get_mut("openssl").unwrap().findings.get_mut(ID);
    finding.unwrap().score = Some(10.0);
    assert_eq!(ends(&[&before, &after]), None);
}

#[test]
fn each_step_is_compared_with_the_one_before() {
    let of = |severity, is_exploited| with(severity, is_exploited);
    // It fell and rose again in one evaluation.
    let steps = [
        &of(Severity::High, false),
        &of(Severity::Low, false),
        &of(Severity::High, false),
    ];
    assert_eq!(ends(&steps), Some(End::Returned(Cause::Severity)));
    // So did a mark that was gone for one step.
    let steps = [true, false, true].map(|one| of(Severity::High, one));
    let steps: Vec<_> = steps.iter().collect();
    assert_eq!(ends(&steps), Some(End::Returned(Cause::Exploited)));
    // Of two reasons in two steps, the exploited one counts.
    let steps = [
        &of(Severity::Low, false),
        &of(Severity::High, false),
        &of(Severity::High, true),
    ];
    assert_eq!(ends(&steps), Some(End::Returned(Cause::Exploited)));
    // It got worse, and the report fixed it.
    let worse = of(Severity::High, true);
    let fixed = super::super::closing::closed(&worse, "2026-12-23T00:00:00.000000Z");
    let steps = [&of(Severity::Low, false), &worse, &fixed];
    assert_eq!(ends(&steps), Some(End::WithFinding));
}
