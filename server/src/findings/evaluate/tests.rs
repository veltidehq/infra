//! The Findings of a Machine for each case: packages of one source, a kernel, an answer that is missing, and the
//! dates.

mod data_changes;
mod ended;
mod kernel_names;
mod kernels;
pub mod planted;
mod restarts;

use super::super::fix::Fix;
use super::super::state::FindingState;
use super::*;
use crate::inventory::Gap;
use crate::vulndata::Severity;
use planted::*;

/// Each Finding that did not end as `source ID date fix: packages`.
pub fn short(findings: &Findings) -> Vec<String> {
    in_words(findings, |one| !one.state.has_ended())
}

/// Each one that ended, with its state in the place of the fix.
pub fn ended(findings: &Findings) -> Vec<String> {
    in_words(findings, |one| one.state.has_ended())
}

fn in_words(findings: &Findings, is_shown: impl Fn(&Finding) -> bool) -> Vec<String> {
    let of_source = |(source, one): (&String, &OfSource)| -> Vec<String> {
        let finding = |(id, finding): (&String, &Finding)| {
            let packages = finding.places.iter().map(|&place| {
                let package = &one.packages[place];
                let version = &package.installed.version;
                let old = package.in_use.as_ref().map(|one| {
                    let names = one.restart.services.iter().chain(&one.restart.others);
                    let names: Vec<_> = names.map(String::as_str).collect();
                    let old = one.version.as_deref().unwrap_or("?");
                    format!(" (old {old}: {})", names.join(" "))
                });
                format!(
                    "{} {version}{}",
                    package.installed.name,
                    old.unwrap_or_default()
                )
            });
            let day = &finding.since[8..10];
            let packages: Vec<_> = packages.collect();
            format!(
                "{source} {id} {day} {}: {}",
                if finding.state.has_ended() {
                    format!("{:?}", finding.state)
                } else {
                    format!("{:?}", finding.fix)
                },
                packages.join(", ")
            )
        };
        let shown = one.findings.iter().filter(|(_, one)| is_shown(one));
        shown.map(finding).collect()
    };
    findings.iter().flat_map(of_source).collect()
}

fn openssl(ids: &[&str]) -> Machine {
    Machine::default()
        .with(OPENSSL, assessed(ids))
        .with(LIBSSL, assessed(ids))
}

#[test]
fn two_packages_of_one_source_are_one_finding() {
    let evaluation = openssl(&["CVE-1"]).evaluate(&Findings::new());
    let expected = ["openssl CVE-1 30 NotInSources: openssl 3.0-1, libssl3t64 3.0-1"];
    assert_eq!(short(&evaluation.findings), expected);
    assert_eq!(evaluation.state, State::Assessed);
    assert_eq!(evaluation.updates, Some(Vec::new()));
}

/// The vendor can say another severity for each package.
#[test]
fn a_finding_has_the_worst_of_its_packages() {
    let machine = |first: &str, second: &str| {
        Machine::default()
            .with(OPENSSL, assessed(&[first]))
            .with(LIBSSL, assessed(&[second]))
    };
    for (first, second) in [("?CVE-1", "!CVE-1"), ("!CVE-1", "?CVE-1")] {
        let found = machine(first, second).evaluate(&Findings::new()).findings;
        let finding = &found["openssl"].findings["CVE-1"];
        assert_eq!(
            (finding.severity, finding.score),
            (Severity::High, Some(7.0))
        );
        assert_eq!((finding.is_exploited, finding.fix), (true, Fix::Refused));
    }
}

#[test]
fn a_kernel_is_one_finding_for_each_vulnerability() {
    let machine = Machine::default()
        .with(
            ["linux-image-1", "6.8-1", "linux-signed"],
            assessed(&["CVE-1", "CVE-2"]),
        )
        .with(
            ["linux-modules-1", "6.8-1", "linux"],
            assessed(&["CVE-1", "CVE-2"]),
        );
    let found = machine.evaluate(&Findings::new()).findings;
    let packages = "linux-image-1 6.8-1, linux-modules-1 6.8-1";
    let expected = ["CVE-1", "CVE-2"].map(|id| format!("linux {id} 30 NotInSources: {packages}"));
    assert_eq!(short(&found), expected);
}

#[test]
fn a_second_report_changes_nothing_and_a_new_vulnerability_has_its_own_date() {
    let before = openssl(&["CVE-1"]).before();
    assert_eq!(openssl(&["CVE-1"]).evaluate(&before).findings, before);
    let found = openssl(&["CVE-1", "CVE-2"]).evaluate(&before).findings;
    let packages = "NotInSources: openssl 3.0-1, libssl3t64 3.0-1";
    let expected = [("CVE-1", "01"), ("CVE-2", "30")];
    let expected = expected.map(|(id, day)| format!("openssl {id} {day} {packages}"));
    assert_eq!(short(&found), expected);
}

#[test]
fn an_answer_without_the_vulnerability_ends_the_finding() {
    let before = openssl(&["CVE-1"]).before();
    assert!(openssl(&[]).evaluate(&before).findings.is_empty());
    // The package is not there any more.
    let removed = Machine::default().with(["bash", "5", "bash"], assessed(&[]));
    let fixed = ["openssl CVE-1 30 Fixed: openssl 3.0-1, libssl3t64 3.0-1"];
    let removed = removed.evaluate(&before).findings;
    assert_eq!(
        (short(&removed), ended(&removed)),
        (vec![], fixed.map(str::to_owned).to_vec())
    );
    // Only one of the two has the fix.
    let one = Machine::default()
        .with(OPENSSL, assessed(&[]))
        .with(LIBSSL, assessed(&["CVE-1"]));
    let expected = ["openssl CVE-1 01 NotInSources: libssl3t64 3.0-1"];
    assert_eq!(short(&one.evaluate(&before).findings), expected);
}

#[test]
fn without_an_answer_the_earlier_findings_stay() {
    let before = openssl(&["CVE-1"]).before();
    let unknown = evaluate(
        &before,
        &Machine::software(None),
        &[],
        source_of,
        News::Report(Some(&Proof::default())),
        NOW,
    );
    assert_eq!(
        (unknown.state, &unknown.findings),
        (State::NoPackages, &before)
    );
    assert_eq!(unknown.updates, None);

    let both = |answer: PackageAnswer| {
        Machine::default()
            .with(OPENSSL, answer.clone())
            .with(LIBSSL, answer)
    };
    for (answer, no_data, match_failed) in [
        (PackageAnswer::NoData, 2, 0),
        (PackageAnswer::MatchFailed, 0, 2),
    ] {
        let evaluation = both(answer).evaluate(&before);
        assert_eq!(evaluation.state, State::NoData);
        assert_eq!(short(&evaluation.findings), short(&before));
        let expected = NotAssessed {
            no_data,
            match_failed,
        };
        assert_eq!(evaluation.not_assessed, expected);
    }
    // Without the package lists, nobody knows the source of any package.
    let gap = Machine::default()
        .with(OPENSSL, PackageAnswer::NoData)
        .with_gap();
    let evaluation = gap.evaluate(&before);
    let expected = ["openssl CVE-1 01 NotInSources: openssl 3.0-1"];
    assert_eq!(short(&evaluation.findings), expected);
    assert_eq!(evaluation.not_assessed, NotAssessed::default());
}

#[test]
fn one_package_without_an_answer_keeps_what_it_had() {
    let before = openssl(&["CVE-1", "CVE-2"]).before();
    let machine = Machine::default()
        .with(OPENSSL, assessed(&["CVE-1", "CVE-3"]))
        .offered("3.0-2", assessed(&[]))
        .with(LIBSSL, PackageAnswer::MatchFailed);
    let evaluation = machine.evaluate(&before);
    let expected = [
        // Nobody knows if an update of the other package has the fix.
        "openssl CVE-1 01 NotInSources: openssl 3.0-1, libssl3t64 3.0-1",
        "openssl CVE-2 01 NotInSources: libssl3t64 3.0-1",
        "openssl CVE-3 30 Available: openssl 3.0-1",
    ];
    assert_eq!(short(&evaluation.findings), expected);
    assert_eq!(evaluation.state, State::Assessed);
}

#[test]
fn a_package_with_an_answer_or_of_somebody_else_keeps_nothing() {
    let before = openssl(&["CVE-1"]).before();
    let beside = |version, gap| {
        let machine = Machine::default().with(OPENSSL, assessed(&[]));
        let machine = machine.with(["libssl3t64", version, "openssl"], PackageAnswer::NoData);
        short(&machine.with_reason(gap).evaluate(&before).findings)
    };
    // The vulnerable version is still there, or nobody knows what the new one is.
    let kept = |version| {
        [format!(
            "openssl CVE-1 01 NotInSources: libssl3t64 {version}"
        )]
    };
    assert_eq!(beside("3.0-1", Gap::OtherSource), kept("3.0-1"));
    assert_eq!(beside("3.0-2", Gap::UnknownSource), kept("3.0-2"));
    assert!(beside("3.0-2", Gap::OtherSource).is_empty());
    // Another package of the source never had it.
    let other = Machine::default().with(OPENSSL, assessed(&[])).with(
        ["libssl-dev", "3.0-1", "openssl"],
        PackageAnswer::MatchFailed,
    );
    assert!(other.evaluate(&before).findings.is_empty());
}

#[test]
fn a_kernel_without_an_answer_keeps_the_findings_of_the_one_before() {
    let image = |number: &str| Machine::default().and_image(number, assessed(&["CVE-1"]));
    let before = image("1").before();
    let failed = || PackageAnswer::MatchFailed;
    // The new version has another name.
    let new = Machine::default().and_image("2", failed());
    let expected = ["linux CVE-1 01 NotInSources: linux-image-2 6.8-2"];
    assert_eq!(short(&new.evaluate(&before).findings), expected);
    // The old one is there and has an answer, so nobody guesses about the new one.
    let both = image("1").and_image("2", failed()).evaluate(&before);
    let expected = ["linux CVE-1 01 NotInSources: linux-image-1 6.8-1"];
    assert_eq!(short(&both.findings), expected);
    // Another version has the fix, also when nobody knows something about one of the packages.
    let modules = ["linux-modules-1", "6.8-1", "linux"];
    let before = image("1").with(modules, assessed(&["CVE-1"])).before();
    let fixed = image("1").with(modules, failed());
    let fixed = fixed.and_image("2", assessed(&[])).evaluate(&before);
    let expected = ["linux CVE-1 01 Available: linux-image-1 6.8-1, linux-modules-1 6.8-1"];
    assert_eq!(short(&fixed.findings), expected);
}

#[test]
fn a_machine_without_one_assessed_package_has_no_data() {
    let state = |machine: Machine| machine.evaluate(&Findings::new()).state;
    assert_eq!(state(Machine::default()), State::NoData);
    let foreign = Machine::default()
        .with(OPENSSL, PackageAnswer::NoData)
        .with_gap();
    assert_eq!(state(foreign), State::NoData);
    let one = Machine::default()
        .with(OPENSSL, PackageAnswer::NoData)
        .with(LIBSSL, assessed(&[]));
    assert_eq!(state(one), State::Assessed);
}
