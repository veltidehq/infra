//! The Findings of an old version that a process still uses: with an answer for it, without one, and when nobody knows the uses.

use super::*;

const NEW: [&str; 3] = ["libssl3t64", "3.0-2", "openssl"];

/// No version with it is installed or in use.
const FIXED: [&str; 1] = ["openssl CVE-1 30 Fixed: libssl3t64 3.0-1"];

/// `libssl3t64 3.0-1` had this Finding when Infra found it first.
fn before(ids: &[&str]) -> Findings {
    Machine::default().with(LIBSSL, assessed(ids)).before()
}

fn updated() -> Machine {
    Machine::default().with(NEW, assessed(&[]))
}

#[test]
fn an_update_without_a_restart_leaves_the_finding() {
    let machine = || updated().in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1"]));
    let found = machine().evaluate(&before(&["CVE-1"])).findings;
    let expected = |day| {
        [format!(
            "openssl CVE-1 {day} Installed: libssl3t64 3.0-2 (old 3.0-1: nginx)"
        )]
    };
    assert_eq!(short(&found), expected("01"));
    let finding = &found["openssl"].findings["CVE-1"];
    assert_eq!(finding.state, FindingState::RestartNeeded);
    // The next report changes nothing.
    assert_eq!(machine().evaluate(&found).findings, found);
    // The first report after the join can say it too.
    let new = machine().evaluate(&Findings::new());
    assert_eq!(short(&new.findings), expected("30"));
    assert_eq!(new.state, State::Assessed);
    // After the restart, no process uses it.
    assert_eq!(ended(&updated().evaluate(&found).findings), FIXED);
}

#[test]
fn an_installed_version_with_the_vulnerability_is_open() {
    let machine = Machine::default().with(NEW, assessed(&["CVE-1"])).in_use(
        "3.0-1",
        &["nginx.service"],
        assessed(&["CVE-1", "CVE-2"]),
    );
    let expected = [
        "openssl CVE-1 01 NotInSources: libssl3t64 3.0-2",
        "openssl CVE-2 30 Installed: libssl3t64 3.0-2 (old 3.0-1: nginx)",
    ];
    let found = machine.evaluate(&before(&["CVE-1"])).findings;
    assert_eq!(short(&found), expected);
    let of_source = &found["openssl"];
    assert_eq!(of_source.restart_of(&of_source.findings["CVE-1"]), None);
}

#[test]
fn only_the_users_of_a_vulnerable_version_are_there() {
    let machine = updated()
        .in_use("2.0-1", &["old-tool"], assessed(&["CVE-1", "CVE-2"]))
        .in_use("3.0-1", &["nginx.service"], assessed(&["CVE-2"]));
    let found = machine.evaluate(&Findings::new()).findings;
    let expected = [
        "openssl CVE-1 30 Installed: libssl3t64 3.0-2 (old 2.0-1: old-tool)",
        "openssl CVE-2 30 Installed: libssl3t64 3.0-2 (old 2.0-1: old-tool), libssl3t64 3.0-2 (old 3.0-1: nginx)",
    ];
    assert_eq!(short(&found), expected);
}

#[test]
fn without_the_old_version_the_change_of_the_package_decides() {
    let unknown = |new| {
        let machine = Machine::default().with(new, assessed(&[]));
        machine.unknown_in_use(&["nginx.service"])
    };
    let failed = || updated().in_use("3.0-1", &["nginx.service"], PackageAnswer::MatchFailed);
    let expected = |old| {
        [format!(
            "openssl CVE-1 01 Installed: libssl3t64 3.0-2 (old {old}: nginx)"
        )]
    };
    let before = before(&["CVE-1"]);
    for (machine, old) in [(unknown(NEW), "?"), (failed(), "3.0-1")] {
        let found = machine.evaluate(&before).findings;
        assert_eq!(short(&found), expected(old));
        // The version is the same as in the report before, and the process still uses the old one.
        let again = unknown(NEW).evaluate(&found).findings;
        assert_eq!(short(&again), expected("?"));
        assert_eq!(ended(&updated().evaluate(&again).findings), FIXED);
    }
    // The installed version is the same, so only new data closed it.
    assert!(unknown(LIBSSL).evaluate(&before).findings.is_empty());
    // Nobody knows a Finding from before the first report.
    assert!(unknown(NEW).evaluate(&Findings::new()).findings.is_empty());
}

#[test]
fn the_change_of_another_package_closes_nothing_here() {
    let before = openssl(&["CVE-1"]).before();
    let only = |package, name: &str| {
        let machine = Machine::default().with(package, assessed(&[]));
        let machine = machine.unknown_in_use(&[name]);
        machine.with(LIBSSL, assessed(&["CVE-1"]))
    };
    // It is still open, because the other package has it.
    let open = only(["openssl", "3.0-2", "openssl"], "tool").evaluate(&before);
    let expected = ["openssl CVE-1 01 NotInSources: libssl3t64 3.0-1"];
    assert_eq!(short(&open.findings), expected);
    // This package never had it.
    let other = Machine::default().with(["libssl-dev", "3.0-2", "openssl"], assessed(&[]));
    let other = other.unknown_in_use(&["tool"]).evaluate(&before);
    assert!(short(&other.findings).is_empty());
    let fixed = ["openssl CVE-1 30 Fixed: openssl 3.0-1, libssl3t64 3.0-1"];
    assert_eq!(ended(&other.findings), fixed);
}

#[test]
fn an_agent_that_does_not_know_the_uses_ends_nothing_after_a_change() {
    let before = before(&["CVE-1"]);
    let found = updated().with_unknown_uses().evaluate(&before).findings;
    let expected = ["openssl CVE-1 01 Installed: libssl3t64 3.0-2 (old ?: )"];
    assert_eq!(short(&found), expected);
    let of_source = &found["openssl"];
    let restart = of_source.restart_of(&of_source.findings["CVE-1"]);
    assert_eq!(restart, Some(crate::inventory::Restart::unknown()));
    let same = Machine::default().with(LIBSSL, assessed(&[]));
    let same = same.with_unknown_uses().evaluate(&before);
    assert!(same.findings.is_empty());
}

/// The match of the new version can fail one time, and the next one says that it has the fix.
#[test]
fn a_change_without_an_answer_is_still_known_later() {
    let failed = || Machine::default().with(NEW, PackageAnswer::MatchFailed);
    let mut found = before(&["CVE-1"]);
    for _ in 0..2 {
        found = failed()
            .unknown_in_use(&["nginx.service"])
            .evaluate(&found)
            .findings;
        let open = ["openssl CVE-1 01 NotInSources: libssl3t64 3.0-2"];
        assert_eq!(short(&found), open);
    }
    assert_eq!(ended(&updated().evaluate(&found).findings), FIXED);
    let used = updated().unknown_in_use(&["nginx.service"]);
    let expected = ["openssl CVE-1 01 Installed: libssl3t64 3.0-2 (old ?: nginx)"];
    assert_eq!(short(&used.evaluate(&found).findings), expected);
}

/// The uses decide about a Finding that needs a restart, and not the answer for the installed version.
#[test]
fn a_waiting_finding_needs_no_answer_for_the_installed_version() {
    let used = updated().in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1"]));
    let waiting = used.evaluate(&before(&["CVE-1"])).findings;
    let failed = || Machine::default().with(NEW, PackageAnswer::MatchFailed);
    let still = failed().in_use("3.0-1", &["nginx.service"], PackageAnswer::MatchFailed);
    assert_eq!(still.evaluate(&waiting).findings, waiting);
    assert_eq!(ended(&failed().evaluate(&waiting).findings), FIXED);
}

/// For example in a container, where nobody knows which kernel runs.
#[test]
fn a_kernel_has_no_rule_for_unknown_uses() {
    let image = |version| ["linux-image-generic", version, "linux"];
    let before = Machine::default().with(image("1"), assessed(&["CVE-1"]));
    let new = Machine::default().with(image("2"), assessed(&[]));
    let found = new.with_unknown_uses().evaluate(&before.before());
    let fixed = ["linux CVE-1 30 Fixed: linux-image-generic 1"];
    assert_eq!(
        (short(&found.findings), ended(&found.findings)),
        (vec![], fixed.map(str::to_owned).to_vec())
    );
    // A tool with the source of a kernel is a package as each other one.
    let tool = |version| ["linux-tools-common", version, "linux"];
    let image = || Machine::default().with(image("1"), assessed(&[]));
    let before = image().with(tool("1"), assessed(&["CVE-1"])).before();
    let new = image().with(tool("2"), assessed(&[])).with_unknown_uses();
    let expected = ["linux CVE-1 01 Installed: linux-tools-common 2 (old ?: )"];
    assert_eq!(short(&new.evaluate(&before).findings), expected);
}

#[test]
fn an_update_never_closes_a_finding_that_needs_a_restart() {
    let machine = Machine::default()
        .with(NEW, assessed(&["CVE-2"]))
        .offered("3.0-3", assessed(&[]))
        .in_use("3.0-1", &["nginx.service"], assessed(&["CVE-1", "CVE-2"]));
    let updates = machine.evaluate(&Findings::new()).updates.unwrap();
    assert_eq!(updates[0].closes, ["CVE-2"]);
}
