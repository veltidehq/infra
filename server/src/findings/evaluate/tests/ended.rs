//! The end of a Finding for each case: what proves a fix, what confirms it, a removed package, a conflict, and the way back.

use super::*;
use crate::findings::ended::{closed, fixed_dates};
use crate::inventory::Kernel::{Next, Old, Unused};
use crate::inventory::Needs;

const NEW: [&str; 3] = ["libssl3t64", "3.0-2", "openssl"];
const LATER: &str = "2026-12-31T00:00:00.000000Z";
const FIXED: [&str; 1] = ["openssl CVE-1 30 Fixed: libssl3t64 3.0-1"];

fn old(ids: &[&str]) -> Machine {
    Machine::default().with(LIBSSL, assessed(ids))
}

fn before() -> Findings {
    old(&["CVE-1"]).before()
}

fn updated() -> Machine {
    Machine::default().with(NEW, assessed(&[]))
}

fn fixed() -> Findings {
    updated().evaluate(&before()).findings
}

/// A Machine that has only another package.
fn without_it() -> Machine {
    Machine::default().with(["bash", "5", "bash"], assessed(&[]))
}

fn assert_only_ended(found: &Findings, expected: &[&str], why: &str) {
    assert_eq!(ended(found), expected, "{why}");
    assert!(short(found).is_empty(), "{why}");
}

#[test]
fn an_update_and_a_restart_by_hand_fix_it() {
    let found = fixed();
    assert_only_ended(&found, &FIXED, "updated");
    // The next report changes nothing.
    assert_eq!(updated().evaluate_at(&found, LATER).findings, found);
    assert_eq!(fixed_dates(&found).into_iter().collect::<Vec<_>>(), [NOW]);
    // Also from "Restart needed", and also when new data comes at the same time and does not have it any more.
    let waiting = updated().in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1"]));
    let waiting = waiting.evaluate(&before()).findings;
    let after = updated().evaluate(&waiting);
    assert_only_ended(&after.findings, &FIXED, "restarted");
    assert_eq!(after.restart, None);
}

#[test]
fn another_answer_for_the_same_version_proves_no_fix() {
    assert!(old(&[]).evaluate(&before()).findings.is_empty());
    // The same for an old version that a process still uses.
    let used = |ids: &[&str]| updated().in_use("3.0-1", &["nginx.service"], assessed(ids));
    let waiting = used(&["CVE-1"]).evaluate(&before()).findings;
    assert!(used(&[]).evaluate(&waiting).findings.is_empty());
    // One of two versions is still there.
    let both = old(&["CVE-1"]).with(OPENSSL, assessed(&["CVE-1"])).before();
    let one = updated().with(OPENSSL, assessed(&[]));
    assert!(one.evaluate(&both).findings.is_empty());
}

#[test]
fn a_new_version_without_an_answer_fixes_nothing_yet() {
    let failed = Machine::default().with(NEW, PackageAnswer::MatchFailed);
    let silent = failed.evaluate(&before()).findings;
    assert_eq!(
        short(&silent),
        ["openssl CVE-1 01 NotInSources: libssl3t64 3.0-2"]
    );
    assert!(ended(&silent).is_empty());
    let answered = updated().evaluate(&silent).findings;
    assert_only_ended(&answered, &FIXED, "the version from before the update");
}

#[test]
fn a_removed_package_waits_for_the_processes_that_use_it() {
    assert_only_ended(&without_it().evaluate(&before()).findings, &FIXED, "unused");

    let used = || without_it().removed_in_use("libssl3t64", "3.0-1", &["nginx.service"]);
    let waiting = used().evaluate(&before());
    let row = |old: &str| {
        [format!(
            "openssl CVE-1 01 Installed: libssl3t64 3.0-1 (old {old})"
        )]
    };
    assert_eq!(short(&waiting.findings), row("3.0-1: nginx"));
    let restart = waiting.restart.unwrap();
    assert_eq!(
        (restart.needs, restart.services.len()),
        (Needs::ServiceRestart, 1)
    );
    let of_source = &waiting.findings["openssl"];
    let finding = &of_source.findings["CVE-1"];
    assert_eq!(finding.state, FindingState::RestartNeeded);
    // It is no installed package any more.
    assert_eq!(of_source.installed_of(finding).count(), 0);
    assert_eq!(of_source.removed_of(finding).count(), 1);
    assert_eq!(
        used().evaluate(&waiting.findings).findings,
        waiting.findings
    );
    let after = without_it().evaluate(&waiting.findings).findings;
    assert_only_ended(&after, &FIXED, "restarted");

    // Nobody knows the uses, so nobody knows if it is fixed.
    let unknown = || without_it().with_unknown_uses();
    let first = unknown().evaluate(&before()).findings;
    assert_eq!(short(&first), row("?: "));
    let again = unknown().evaluate(&first).findings;
    assert_eq!(again, first);
    assert_only_ended(&without_it().evaluate(&again).findings, &FIXED, "known");

    // The same for an Agent that knows only the uses of the installed packages. What it says still counts.
    let partly = without_it().with_unknown_removals().evaluate(&before());
    assert_eq!(short(&partly.findings), row("?: "));
    let named = used().with_unknown_removals().evaluate(&before());
    assert_eq!(short(&named.findings), row("3.0-1: nginx"));
    let updated = updated().with_unknown_removals().evaluate(&before());
    assert_only_ended(&updated.findings, &FIXED, "an update needs no removal");

    // Another package is still installed and has it, so the Finding is open.
    let both = || old(&["CVE-1"]).with(OPENSSL, assessed(&["CVE-1"])).before();
    let open = Machine::default().with(OPENSSL, assessed(&["CVE-1"]));
    let open = open.removed_in_use("libssl3t64", "3.0-1", &["nginx.service"]);
    let found = open.evaluate(&both()).findings;
    assert_eq!(
        short(&found),
        ["openssl CVE-1 01 NotInSources: openssl 3.0-1"]
    );
}

/// For example `libstdc++6`, whose source has a new name in each release.
#[test]
fn an_update_from_another_source_still_waits_for_its_restart() {
    let new = ["libssl3t64", "4.0-1", "openssl-4"];
    let moved = || Machine::default().with(new, assessed(&[]));
    for (used, old) in [
        (
            moved().in_use("3.0-1", &["nginx.service"], assessed(&[])),
            "3.0-1: nginx",
        ),
        (moved().unknown_in_use(&["nginx.service"]), "?: nginx"),
        (moved().with_unknown_uses(), "?: "),
    ] {
        let found = used.evaluate(&before()).findings;
        let row = format!("openssl CVE-1 01 Installed: libssl3t64 4.0-1 (old {old})");
        assert_eq!(short(&found), [row]);
        assert_only_ended(&moved().evaluate(&found).findings, &FIXED, old);
    }
    assert_only_ended(&moved().evaluate(&before()).findings, &FIXED, "unused");
    // The same version is still there, so only the name of its source is new.
    let same = Machine::default().with(["libssl3t64", "3.0-1", "openssl-3"], assessed(&[]));
    assert!(same.evaluate(&before()).findings.is_empty());
}

#[test]
fn a_removed_kernel_has_no_unknown_use() {
    let image = |number: &str, ids: &[&str]| Machine::default().and_image(number, assessed(ids));
    let before = image("6.8.0-1", &["CVE-1"]).is(Next).before();
    let after = image("6.8.0-2", &[]).is(Next).with_unknown_uses();
    // The use of the kernel comes from its own names, so this one stands for an Agent that knows no process.
    let found = after.evaluate(&before).findings;
    let waiting = "linux CVE-1 01 Installed: linux-image-6.8.0-2 6.8-6.8.0-2 (old ?: )";
    assert!(
        !short(&found).iter().any(|one| one.contains("6.8.0-1 ")),
        "{found:?}"
    );
    assert!(short(&found).iter().all(|one| one == waiting), "{found:?}");
    let nothing = without_it().with_unknown_uses().evaluate(&before).findings;
    let fixed = ["linux CVE-1 30 Fixed: linux-image-6.8.0-1 6.8-6.8.0-1"];
    assert_only_ended(&nothing, &fixed, "no kernel is installed");
}

#[test]
fn a_reboot_fixes_it_also_with_the_old_kernel_on_the_disk() {
    let both = |old, next| {
        let machine = Machine::default()
            .and_image("1", assessed(&["CVE-1"]))
            .is(old);
        machine.and_image("2", assessed(&[])).is(next)
    };
    let before = Machine::default().and_image("1", assessed(&["CVE-1"]));
    let waiting = both(Old, Next).evaluate(&before.is(Next).before()).findings;
    assert_eq!(short(&waiting).len(), 1);
    let after = both(Unused, Next).evaluate(&waiting).findings;
    let fixed = ["linux CVE-1 30 Fixed: linux-image-1 6.8-1"];
    assert_only_ended(&after, &fixed, "rebooted");
}

#[test]
fn only_a_whole_report_after_24_hours_confirms_it() {
    let found = fixed();
    let confirm = |machine: Machine| machine.confirms(NOW).evaluate_at(&found, LATER).findings;
    let confirmed = ["openssl CVE-1 31 Confirmed: libssl3t64 3.0-1"];
    assert_only_ended(&confirm(updated()), &confirmed, "24 hours");
    let later = updated().confirms(NOW).evaluate(&confirm(updated()));
    assert_only_ended(&later.findings, &confirmed, "it stays");
    // Another fix has another date.
    let other = updated().confirms(BEFORE).evaluate_at(&found, LATER);
    assert_only_ended(&other.findings, &FIXED, "another date");
    // One package of the source has no answer. Another source changes nothing.
    let silent = updated().with(OPENSSL, PackageAnswer::MatchFailed);
    assert_only_ended(&confirm(silent), &FIXED, "no answer");
    let foreign = ["tool", "1", "tool"];
    let foreign = updated().with(foreign, PackageAnswer::NoData).with_gap();
    assert_only_ended(&confirm(foreign), &confirmed, "another source");
    assert_only_ended(&confirm(without_it()), &confirmed, "nothing is installed");
    // Without the packages, nothing changes.
    let proof = Proof {
        is_in_conflict: false,
        confirmed: [NOW.to_owned()].into(),
    };
    let nothing = evaluate(
        &found,
        &Machine::software(None),
        &[],
        source_of,
        &proof,
        LATER,
    );
    assert_eq!(nothing.findings, found);
}

#[test]
fn a_conflict_proves_nothing() {
    let waiting = updated().in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1"]));
    let waiting = waiting.evaluate(&before()).findings;
    for earlier in [before(), waiting] {
        let found = updated().in_conflict().evaluate(&earlier).findings;
        assert_eq!(short(&found), short(&earlier));
        assert!(ended(&found).is_empty());
        // After the conflict, the next report proves it.
        assert_only_ended(&updated().evaluate(&found).findings, &FIXED, "later");
    }
    let found = updated().in_conflict().confirms(NOW).evaluate(&fixed());
    assert_only_ended(&found.findings, &FIXED, "not confirmed");
    // A vulnerability that is there is never hidden.
    let back = old(&["CVE-1"]).in_conflict().evaluate(&fixed()).findings;
    assert_eq!(short(&back).len(), 1);
}

#[test]
fn the_same_finding_comes_back_with_a_new_date() {
    let confirmed = updated().confirms(NOW).evaluate(&fixed()).findings;
    for earlier in [fixed(), confirmed] {
        let back = old(&["CVE-1", "CVE-2"])
            .evaluate_at(&earlier, LATER)
            .findings;
        let findings = &back["openssl"].findings;
        let came_back = |id: &str| {
            (
                findings[id].came_back,
                findings[id].state,
                &*findings[id].since,
            )
        };
        assert_eq!(came_back("CVE-1"), (true, FindingState::Open, LATER));
        assert_eq!(came_back("CVE-2"), (false, FindingState::Open, LATER));
        // It stays so in the next report, and while only a process still uses it.
        let used = updated().in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1"]));
        let waiting = used.evaluate(&back).findings;
        let finding = &waiting["openssl"].findings["CVE-1"];
        let state = (finding.came_back, finding.state, &*finding.since);
        assert_eq!(state, (true, FindingState::RestartNeeded, LATER));
        // The next fix is a new one.
        let again = updated().evaluate(&waiting).findings;
        assert!(!again["openssl"].findings["CVE-1"].came_back);
    }
    // An old version that runs again brings it back too.
    let used = updated().in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1"]));
    let back = used.evaluate(&fixed()).findings;
    assert!(back["openssl"].findings["CVE-1"].came_back);
}

#[test]
fn the_end_of_the_machine_closes_each_finding() {
    let machine = Machine::default()
        .with(NEW, assessed(&["CVE-2", "CVE-3"]))
        .in_use("3.0-0", &["nginx.service"], assessed(&["CVE-3", "CVE-4"]));
    let mixed = machine.evaluate(&before()).findings;
    assert_eq!((short(&mixed).len(), ended(&mixed).len()), (3, 1));
    let all = closed(&mixed, LATER);
    let rows = [
        "openssl CVE-1 31 Closed: libssl3t64 3.0-1",
        "openssl CVE-2 31 Closed: libssl3t64 3.0-2",
        "openssl CVE-3 31 Closed: libssl3t64 3.0-2",
        "openssl CVE-4 31 Closed: libssl3t64 3.0-0",
    ];
    assert_only_ended(&all, &rows, "removed");
    assert_eq!(closed(&all, NOW), all, "a second time changes nothing");
}

#[test]
fn an_unknown_version_does_not_lose_the_one_from_before() {
    let mut found = before();
    for _ in 0..2 {
        found = updated()
            .unknown_in_use(&["nginx.service"])
            .evaluate(&found)
            .findings;
        assert_eq!(short(&found).len(), 1);
    }
    assert_only_ended(&updated().evaluate(&found).findings, &FIXED, "restarted");
}
