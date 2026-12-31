//! New data without a new report: what closes a Finding, what stays because nothing proves a fix, and how a Closed one comes back.

use super::*;
use crate::findings::closing::closed;
use crate::inventory::Kernel::{Next, Old, Unused};

const NEW: [&str; 3] = ["libssl3t64", "3.0-2", "openssl"];
const LATER: &str = "2026-12-31T00:00:00.000000Z";
const CLOSED: [&str; 1] = ["openssl CVE-1 30 Closed: libssl3t64 3.0-1"];
const FIXED: [&str; 1] = ["openssl CVE-1 30 Fixed: libssl3t64 3.0-1"];

fn old(ids: &[&str]) -> Machine {
    Machine::default().with(LIBSSL, assessed(ids))
}

fn updated(ids: &[&str]) -> Machine {
    Machine::default().with(NEW, assessed(ids))
}

/// The update, while nginx still uses the old version.
fn used(ids: &[&str]) -> Machine {
    updated(&[]).in_use("3.0-1", &["nginx.service"], assessed(ids))
}

fn before() -> Findings {
    old(&["CVE-1"]).before()
}

fn assert_only_ended(found: &Findings, expected: &[&str], why: &str) {
    assert_eq!(ended(found), expected, "{why}");
    assert!(short(found).is_empty(), "{why}");
}

fn first(findings: &Findings) -> &Finding {
    &findings["openssl"].findings["CVE-1"]
}

#[test]
fn a_withdrawn_vulnerability_is_closed_and_never_fixed() {
    let closed_now = old(&[]).with_new_data(&before());
    assert_only_ended(&closed_now, &CLOSED, "installed");
    assert!(first(&closed_now).is_closed_by_data);
    let waiting = used(&["CVE-1"]).evaluate(&before()).findings;
    assert_eq!(first(&waiting).state, FindingState::RestartNeeded);
    assert_only_ended(&used(&[]).with_new_data(&waiting), &CLOSED, "in use");
    // One of two versions is still there.
    let both = old(&["CVE-1"]).with(OPENSSL, assessed(&["CVE-1"])).before();
    let one = updated(&[]).with(OPENSSL, assessed(&[]));
    assert_eq!(ended(&one.with_new_data(&both)).len(), 1);
    // Also with two Agents that have one identity.
    let conflict = old(&[]).in_conflict().with_new_data(&before());
    assert_only_ended(&conflict, &CLOSED, "conflict");
    // The next reports change nothing, with the old version and with a new one.
    for report in [old(&[]), updated(&[])] {
        let later = report.confirms(NOW).evaluate_at(&closed_now, LATER);
        assert_only_ended(&later.findings, &CLOSED, "a later report");
    }
}

#[test]
fn a_withdrawn_vulnerability_of_a_kernel_is_closed() {
    let machine = |ids: &[&str]| {
        let machine = Machine::default().and_image("1", assessed(ids)).is(Old);
        machine.and_image("2", assessed(&[])).is(Next)
    };
    let waiting = machine(&["CVE-1"]).before();
    let row = ["linux CVE-1 30 Closed: linux-image-1 6.8-1"];
    assert_only_ended(&machine(&[]).with_new_data(&waiting), &row, "it runs");
    // On the disk alone it is no vulnerable version that the Machine has, so the next report decides.
    let machine = Machine::default().and_image("1", assessed(&[])).is(Unused);
    let machine = || machine.and_image("2", assessed(&[])).is(Next);
    let found = machine().with_new_data(&waiting);
    assert!(ended(&found).is_empty(), "{found:?}");
}

#[test]
fn new_data_never_proves_a_fix() {
    // The new version had no answer, and the new data has one without the vulnerability.
    let failed = Machine::default().with(NEW, PackageAnswer::MatchFailed);
    let silent = failed.evaluate(&before()).findings;
    let after = updated(&[]).with_new_data(&silent);
    assert_eq!(after, silent, "nothing proves it yet");
    // A start of the Server evaluates the last report again, and that is no new one.
    assert_eq!(updated(&[]).again(&after), silent);
    let fixed = updated(&[]).evaluate(&after).findings;
    assert_only_ended(&fixed, &FIXED, "the next report");
    // Also the 24 hours are only for a report.
    let still = updated(&[]).confirms(NOW).with_new_data(&fixed);
    assert_eq!(still, fixed);
    assert_eq!(updated(&[]).confirms(NOW).again(&fixed), fixed);
}

/// New data and a new report wait together.
#[test]
fn the_data_comes_first_with_the_inventory_from_before() {
    let both = |ids: &[&str]| updated(&[]).evaluate(&old(ids).with_new_data(&before()));
    let withdrawn = both(&[]).findings;
    assert_only_ended(&withdrawn, &CLOSED, "withdrawn and updated");
    assert_only_ended(&both(&["CVE-1"]).findings, &FIXED, "updated");
    // A vulnerability that is only in the new data was there, so it is Fixed too.
    let new = both(&["CVE-1", "CVE-2"]).findings;
    let row = "openssl CVE-2 30 Fixed: libssl3t64 3.0-1";
    assert_only_ended(&new, &[FIXED[0], row], "new");
}

#[test]
fn an_ended_finding_comes_back_with_new_data() {
    let closed_now = old(&[]).with_new_data(&before());
    let fixed = updated(&[]).evaluate(&before()).findings;
    let confirmed = updated(&[]).confirms(NOW).evaluate(&fixed).findings;
    for (earlier, machine, state) in [
        (&closed_now, old(&["CVE-1"]), FindingState::Open),
        (&closed_now, used(&["CVE-1"]), FindingState::RestartNeeded),
        (&fixed, updated(&["CVE-1"]), FindingState::Open),
        (&confirmed, updated(&["CVE-1"]), FindingState::Open),
    ] {
        let back = machine.with_new_data(earlier);
        let finding = first(&back);
        assert_eq!((finding.state, finding.came_back), (state, true));
        assert_eq!(finding.since, NOW);
        assert!(!finding.is_closed_by_data);
    }
}

#[test]
fn a_closed_finding_keeps_its_reason_after_the_end_of_the_machine() {
    let machine = old(&["CVE-1", "CVE-2"]).before();
    let mixed = old(&["CVE-2"]).with_new_data(&machine);
    let all = closed(&mixed, LATER);
    let findings = &all["openssl"].findings;
    let reason = |id: &str| (findings[id].is_closed_by_data, &*findings[id].since);
    assert_eq!(reason("CVE-1"), (true, NOW));
    assert_eq!(reason("CVE-2"), (false, LATER));
}

#[test]
fn a_fixed_finding_says_that_a_package_has_no_answer() {
    let foreign = || {
        let machine = updated(&[]).with(OPENSSL, assessed(&[]));
        machine.with_reason(Gap::OtherSource)
    };
    let fixed = foreign().evaluate(&before()).findings;
    assert_only_ended(&fixed, &FIXED, "another package is from somebody else");
    assert!(first(&fixed).lacks_answer);
    let still = foreign().confirms(NOW).evaluate(&fixed).findings;
    assert_eq!(still, fixed, "not confirmed");
    // It follows each evaluation, also the one of new data.
    let known = || updated(&[]).with(OPENSSL, assessed(&[]));
    assert!(!first(&known().with_new_data(&fixed)).lacks_answer);
    let confirmed = known().confirms(NOW).evaluate(&fixed).findings;
    assert_eq!(first(&confirmed).state, FindingState::Confirmed);
    assert!(!first(&confirmed).lacks_answer);
    // An open one with a package without an answer says it with its fix.
    let open = old(&["CVE-1"]).with(OPENSSL, PackageAnswer::MatchFailed);
    assert!(!first(&open.evaluate(&before()).findings).lacks_answer);
}
