//! The words of a fix, one version for a kernel, and what each update closes.

use super::super::evaluate::tests::planted::{LIBSSL, Machine, OPENSSL, assessed, package};
use super::super::finding::Findings;
use super::*;
use crate::inventory::Offer;
use crate::vulndata::PackageAnswer;

/// The word for one Finding of these packages.
fn word(machine: Machine) -> Fix {
    let findings = machine.evaluate(&Findings::new()).findings;
    findings.values().next().unwrap().findings["CVE-1"].fix
}

#[test]
fn the_fix_has_one_of_five_words() {
    let clean = || assessed(&[]);
    let one = |id: &str| Machine::default().with(OPENSSL, assessed(&[id]));
    assert_eq!(word(one("CVE-1").offered("3.0-2", clean())), Fix::Available);
    assert_eq!(
        word(one("CVE-1").offered("3.0-2", clean()).held()),
        Fix::Held
    );
    assert_eq!(word(one("CVE-1")), Fix::NotInSources);
    assert_eq!(word(one("-CVE-1")), Fix::NotReleased);
    assert_eq!(word(one("?CVE-1")), Fix::NotReleased);
    assert_eq!(word(one("!CVE-1")), Fix::Refused);
    // A hold on a package without a fix blocks nothing.
    assert_eq!(word(one("CVE-1").held()), Fix::NotInSources);
    let still = one("CVE-1").offered("3.0-2", assessed(&["CVE-1"]));
    assert_eq!(word(still), Fix::NotInSources);
    let unknown = one("CVE-1").offered("3.0-2", PackageAnswer::MatchFailed);
    assert_eq!(word(unknown), Fix::NotInSources);
}

#[test]
fn an_offer_that_nobody_knows_now_takes_no_fix_away() {
    let one = || Machine::default().with(OPENSSL, assessed(&["CVE-1"]));
    let offered = || one().offered("3.0-2", assessed(&[]));
    let next = |earlier: Machine, machine: Machine| {
        machine.evaluate(&earlier.before()).findings["openssl"].findings["CVE-1"].fix
    };
    assert_eq!(
        next(offered(), one().with_unknown_updates()),
        Fix::Available
    );
    let held = offered().held();
    assert_eq!(next(held, one().with_unknown_updates()), Fix::Held);
    let failed = one().offered("3.0-3", PackageAnswer::MatchFailed);
    assert_eq!(next(offered(), failed), Fix::Available);
    // Each known answer decides, also the one that no update is there.
    assert_eq!(next(offered(), one()), Fix::NotInSources);
    let still = one().offered("3.0-3", assessed(&["CVE-1"]));
    assert_eq!(next(offered(), still), Fix::NotInSources);
    assert_eq!(next(one(), one().with_unknown_updates()), Fix::NotInSources);
}

/// The database and the contract have both.
#[test]
fn a_fix_has_one_word_everywhere() {
    for fix in [
        Fix::Installed,
        Fix::Available,
        Fix::Held,
        Fix::NotInSources,
        Fix::NotReleased,
        Fix::Refused,
    ] {
        assert_eq!(serde_json::to_value(fix).unwrap(), fix.word());
    }
}

#[test]
fn each_package_of_a_finding_needs_its_offer() {
    let first = || {
        Machine::default()
            .with(OPENSSL, assessed(&["CVE-1"]))
            .offered("3.0-2", assessed(&[]))
    };
    let second = || first().with(LIBSSL, assessed(&["CVE-1"]));
    assert_eq!(word(second()), Fix::NotInSources);
    assert_eq!(
        word(second().offered("3.0-2", assessed(&[]))),
        Fix::Available
    );
    assert_eq!(
        word(second().offered("3.0-2", assessed(&[])).held()),
        Fix::Held
    );
    // A package of the same source without the vulnerability needs none.
    let clean = first().with(LIBSSL, assessed(&[]));
    assert_eq!(word(clean), Fix::Available);
}

#[test]
fn one_version_of_a_kernel_with_the_fix_is_sufficient() {
    let old = || {
        Machine::default()
            .with(
                ["linux-image-1", "6.8-1", "linux-signed"],
                assessed(&["CVE-1"]),
            )
            .with(["linux-modules-1", "6.8-1", "linux"], assessed(&["CVE-1"]))
    };
    let meta = || {
        old().with(
            ["linux-image-generic", "6.8-1", "linux-meta"],
            assessed(&["CVE-1"]),
        )
    };
    assert_eq!(word(old()), Fix::NotInSources);
    assert_eq!(word(meta()), Fix::NotInSources);
    assert_eq!(
        word(meta().offered("6.8-2", assessed(&["CVE-1"]))),
        Fix::NotInSources
    );
    assert_eq!(word(meta().offered("6.8-2", assessed(&[]))), Fix::Available);
    assert_eq!(
        word(meta().offered("6.8-2", assessed(&[])).held()),
        Fix::Held
    );
    // Two offers, and only one of them is held.
    let two = meta().offered("6.8-2", assessed(&[])).held();
    let two = two.with(
        ["linux-image-lowlatency", "6.8-1", "linux-meta"],
        assessed(&["CVE-1"]),
    );
    assert_eq!(word(two.offered("6.8-2", assessed(&[]))), Fix::Available);
    // The newer one is installed already.
    let newer = old().with(["linux-image-2", "6.8-2", "linux-signed"], assessed(&[]));
    assert_eq!(word(newer), Fix::Available);
    let unknown = old().with(
        ["linux-image-2", "6.8-2", "linux-signed"],
        PackageAnswer::MatchFailed,
    );
    assert_eq!(word(unknown), Fix::NotInSources);
    // Grype never finds anything for the headers, and a tool is no kernel.
    for name in ["linux-libc-dev", "linux-headers-1", "linux-tools-common"] {
        let beside = old().with([name, "6.8-1", "linux"], assessed(&[]));
        assert_eq!(word(beside), Fix::NotInSources, "{name}");
        let offered = old().with([name, "6.8-1", "linux"], assessed(&[]));
        let evaluation = offered
            .offered("6.8-2", assessed(&[]))
            .evaluate(&Findings::new());
        assert!(evaluation.updates.unwrap()[0].closes.is_empty(), "{name}");
    }
}

/// The same Finding never says at one place that the update closes it, and at the other that there is no fix.
#[test]
fn an_update_closes_only_what_has_a_fix() {
    let first = Machine::default()
        .with(OPENSSL, assessed(&["CVE-1"]))
        .offered("3.0-2", assessed(&[]));
    let alone = first.with(LIBSSL, assessed(&["CVE-1"]));
    let evaluation = alone.evaluate(&Findings::new());
    assert!(evaluation.updates.unwrap()[0].closes.is_empty());
}

#[test]
fn each_update_names_what_it_closes() {
    let machine = Machine::default()
        .with(OPENSSL, assessed(&["CVE-1", "CVE-2"]))
        .offered("3.0-2", assessed(&["CVE-2"]))
        .held()
        .with(LIBSSL, assessed(&["CVE-3"]))
        .with(
            ["linux-image-1", "6.8-1", "linux-signed"],
            assessed(&["CVE-8", "CVE-9"]),
        )
        .with(
            ["linux-image-generic", "6.8-1", "linux-meta"],
            assessed(&["CVE-8"]),
        )
        .offered("6.8-2", assessed(&["CVE-8"]))
        .with(["docker-ce", "1", "docker"], PackageAnswer::NoData)
        .with_gap();
    let mut machine = machine;
    let foreign = machine.installed.last_mut().unwrap();
    let package = package("docker-ce", "2", "docker");
    foreign.offer = Some(Offer {
        package,
        is_of_vendor: false,
    });
    let updates = machine.evaluate(&Findings::new()).updates.unwrap();
    let shown: Vec<_> = updates
        .iter()
        .map(|one| {
            let versions = [
                one.installed_versions.join(" "),
                one.offered_version.clone(),
            ];
            (
                &*one.name,
                versions.join(" to "),
                one.is_held,
                one.is_assessed,
                one.closes.join(" "),
            )
        })
        .collect();
    let expected = [
        ("docker-ce", "1 to 2", false, false, ""),
        // The metapackage does not have CVE-9 itself, and it brings the kernel without it.
        (
            "linux-image-generic",
            "6.8-1 to 6.8-2",
            false,
            true,
            "CVE-9",
        ),
        ("openssl", "3.0-1 to 3.0-2", true, true, "CVE-1"),
    ];
    let expected = expected.map(|(name, versions, is_held, is_assessed, closes)| {
        (
            name,
            versions.to_owned(),
            is_held,
            is_assessed,
            closes.to_owned(),
        )
    });
    assert_eq!(shown, expected);
}

#[test]
fn a_kernel_with_several_installed_versions_is_one_update() {
    let kernel = |version| ["kernel-core", version, "linux"];
    let machine = Machine::default()
        .with(kernel("1"), assessed(&["CVE-1", "CVE-2"]))
        .offered("3", assessed(&[]))
        .with(kernel("2"), assessed(&["CVE-1"]))
        .offered("3", assessed(&[]));
    let evaluation = machine.evaluate(&Findings::new());
    let updates = evaluation.updates.unwrap();
    let [update] = &updates[..] else {
        panic!("{updates:?}")
    };
    assert_eq!(update.installed_versions, ["1", "2"]);
    assert_eq!(update.closes, ["CVE-1", "CVE-2"]);
}
