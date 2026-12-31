//! The Findings of a Machine with several kernels: the one that runs, the one of the next start, and the ones that only lie on the disk.

use super::*;
use crate::inventory::Kernel::{Candidate, Next, Old, Running, Unused};
use crate::inventory::{Kernel, Needs};

/// An image and its modules, which count together.
fn and_kernel(machine: Machine, number: &str, kernel: Kernel, answer: &PackageAnswer) -> Machine {
    let (name, version) = (format!("linux-modules-{number}"), format!("6.8-{number}"));
    let machine = machine.and_image(number, answer.clone()).is(kernel);
    let modules = machine.with([&name, &version, "linux"], answer.clone());
    modules.is(kernel)
}

fn machine(all: &[(&str, Kernel, PackageAnswer)]) -> Machine {
    let all = all.iter();
    all.fold(Machine::default(), |machine, (number, kernel, answer)| {
        and_kernel(machine, number, *kernel, answer)
    })
}

/// Kernel 1 ran and was the next one.
fn before(ids: &[&str]) -> Findings {
    machine(&[("1", Next, assessed(ids))]).before()
}

/// The Finding of a kernel and its modules, as `short` has it.
fn row(id: &str, day: &str, fix: &str, numbers: &[&str]) -> String {
    let both = |number: &&str| format!("linux-image-{number}, linux-modules-{number}");
    let packages = numbers.iter().map(both).collect::<Vec<_>>().join(", ");
    let end = if fix == "Installed" { " (old N: )" } else { "" };
    let package = |name: &str| {
        let version = format!("6.8-{}", &name[name.len() - 1..]);
        format!("{name} {version}{}", end.replace('N', &version))
    };
    let packages: Vec<_> = packages.split(", ").map(package).collect();
    format!("linux {id} {day} {fix}: {}", packages.join(", "))
}

#[test]
fn only_the_old_kernel_has_it() {
    let new = || {
        machine(&[
            ("1", Old, assessed(&["CVE-1", "CVE-2"])),
            ("2", Next, assessed(&["CVE-2"])),
        ])
    };
    let found = new().evaluate(&before(&["CVE-1", "CVE-2"]));
    let expected = [
        row("CVE-1", "01", "Installed", &["1"]),
        // The next kernel has it too, and no update has the fix.
        row("CVE-2", "01", "NotInSources", &["1", "2"]),
    ];
    assert_eq!(short(&found.findings), expected);
    let of_source = &found.findings["linux"];
    let restart = of_source.restart_of(&of_source.findings["CVE-1"]);
    assert_eq!(restart, Some(Restart::of_kernel()));
    assert_eq!(found.restart, restart);
    // The next report changes nothing.
    assert_eq!(new().evaluate(&found.findings).findings, found.findings);

    let after = machine(&[
        ("1", Unused, assessed(&["CVE-1", "CVE-2"])),
        ("2", Next, assessed(&["CVE-2"])),
    ]);
    let after = after.evaluate(&found.findings);
    let expected = [row("CVE-2", "01", "NotInSources", &["2"])];
    assert_eq!(short(&after.findings), expected);
    assert_eq!(after.restart, None);
}

#[test]
fn the_offer_of_a_metapackage_has_the_fix_of_the_next_kernel() {
    let machine = machine(&[
        ("1", Old, assessed(&["CVE-1"])),
        ("2", Next, assessed(&["CVE-1"])),
    ]);
    // A metapackage opens nothing itself, also with an answer that has more.
    let meta = ["linux-image-generic", "6.8-2", "linux-meta"];
    let machine = machine.with(meta, assessed(&["CVE-1", "CVE-9"])).is(Unused);
    let found = machine
        .offered("6.8-3", assessed(&[]))
        .evaluate(&Findings::new());
    let expected = [row("CVE-1", "30", "Available", &["1", "2"])];
    assert_eq!(short(&found.findings), expected);
    assert_eq!(found.updates.unwrap()[0].closes, ["CVE-1"]);
}

#[test]
fn an_older_kernel_that_somebody_chose_is_open() {
    let machine = machine(&[
        ("1", Next, assessed(&["CVE-1"])),
        ("2", Unused, assessed(&[])),
    ]);
    let found = machine.evaluate(&Findings::new());
    let expected = [row("CVE-1", "30", "Available", &["1"])];
    assert_eq!(short(&found.findings), expected);
    assert_eq!(found.restart, None);
}

#[test]
fn without_an_answer_for_the_next_kernel_the_finding_is_open() {
    let failed = || PackageAnswer::MatchFailed;
    let silent = || machine(&[("1", Old, assessed(&["CVE-1"])), ("2", Next, failed())]);
    let open = [row("CVE-1", "01", "NotInSources", &["1"])];
    let found = silent().evaluate(&before(&["CVE-1"]));
    assert_eq!(short(&found.findings), open);
    assert_eq!(found.not_assessed.match_failed, 2);
    // One of two images of the next kernel is not sufficient, but it shows that a version with the fix is there.
    let both = silent().and_image("3", assessed(&[])).is(Next);
    let available = [row("CVE-1", "01", "Available", &["1"])];
    assert_eq!(
        short(&both.evaluate(&before(&["CVE-1"])).findings),
        available
    );

    // After the reboot nobody knows more, and the old kernel does not run any more.
    let after = machine(&[("1", Unused, assessed(&["CVE-1"])), ("2", Next, failed())]);
    let after = after.evaluate(&found.findings).findings;
    let expected = [row("CVE-1", "01", "NotInSources", &["2"])];
    assert_eq!(short(&after), expected);
}

#[test]
fn without_an_answer_for_the_old_kernel_its_earlier_findings_stay() {
    let of =
        |old: PackageAnswer, next: PackageAnswer| machine(&[("1", Old, old), ("2", Next, next)]);
    let failed = || PackageAnswer::MatchFailed;
    let before = before(&["CVE-1", "CVE-2"]);
    let found = of(failed(), assessed(&["CVE-2"])).evaluate(&before);
    // The one that runs possibly still has CVE-2 too.
    let expected = [
        row("CVE-1", "01", "Installed", &["1"]),
        row("CVE-2", "01", "NotInSources", &["2", "1"]),
    ];
    let shown = short(&found.findings);
    assert_eq!(shown, expected);
    let again = of(failed(), assessed(&["CVE-2"])).evaluate(&found.findings);
    assert_eq!(short(&again.findings), shown);

    // Nobody knows anything, so nothing changes.
    let nothing = of(failed(), failed()).evaluate(&found.findings).findings;
    assert_eq!(short(&nothing)[0], expected[0]);
    assert_eq!(nothing["linux"].findings["CVE-2"].fix, Fix::NotInSources);

    // The old kernel that only lies on the disk keeps nothing.
    let after = machine(&[("1", Unused, failed()), ("2", Next, assessed(&[]))]);
    let after = after.evaluate(&found.findings).findings;
    let packages = "linux-image-1 6.8-1, linux-modules-1 6.8-1";
    // Kernel 2 is still there with another answer, and that proves nothing about CVE-2.
    let fixed = [format!("linux CVE-1 30 Fixed: {packages}")];
    assert_eq!((short(&after), ended(&after)), (vec![], fixed.to_vec()));
}

#[test]
fn an_unknown_next_kernel_can_be_one_with_the_fix() {
    let of = |candidate: PackageAnswer| {
        let machine = machine(&[
            ("1", Running, assessed(&["CVE-1"])),
            ("2", Candidate, candidate),
        ]);
        short(&machine.evaluate(&before(&["CVE-1"])).findings)
    };
    let fixed = [row("CVE-1", "01", "Installed", &["1"])];
    let open = [row("CVE-1", "01", "NotInSources", &["1"])];
    assert_eq!(of(assessed(&["CVE-9"])), fixed, "and CVE-9 does not run");
    assert_eq!(of(assessed(&["CVE-1"])), open);
    assert_eq!(of(PackageAnswer::MatchFailed), open);
    let alone = machine(&[("1", Running, assessed(&["CVE-1"]))]);
    let alone = alone.evaluate(&before(&["CVE-1"]));
    assert_eq!(short(&alone.findings), open);
}

#[test]
fn the_next_kernel_can_come_from_another_source() {
    let next = ["linux-image-9", "6.17-9", "linux-signed-hwe-6.17"];
    let machine = |answer| {
        let old = machine(&[("1", Old, assessed(&["CVE-1"]))]);
        old.with(next, answer).is(Next)
    };
    let found = machine(assessed(&["CVE-2"])).evaluate(&before(&["CVE-1"]));
    let found = found.findings;
    let expected = [
        row("CVE-1", "01", "Installed", &["1"]),
        "linux-hwe-6.17 CVE-2 30 NotInSources: linux-image-9 6.17-9".to_owned(),
    ];
    assert_eq!(short(&found), expected);
    // Without an answer for it, nobody knows if the reboot helps.
    let silent = machine(PackageAnswer::MatchFailed).evaluate(&before(&["CVE-1"]));
    let open = [row("CVE-1", "01", "NotInSources", &["1"])];
    assert_eq!(short(&silent.findings), open);
}

#[test]
fn a_removed_kernel_that_runs_is_an_old_version() {
    let next = |answer| Machine::default().and_image("2", answer).is(Next);
    let removed = |version, old, new| {
        let found = next(new).replaced(version, old);
        short(&found.evaluate(&before(&["CVE-1"])).findings)
    };
    let clean = || assessed(&[]);
    let failed = || PackageAnswer::MatchFailed;
    let known = Some("6.8-1");
    let both = removed(known, assessed(&["CVE-1", "CVE-3"]), clean());
    let waiting =
        |id, day, old| format!("linux {id} {day} Installed: linux-image-2 6.8-2 (old {old}: )");
    let expected = [
        waiting("CVE-1", "01", "6.8-1"),
        waiting("CVE-3", "30", "6.8-1"),
    ];
    assert_eq!(both, expected);
    // Without its version or its answer, the earlier Findings stay.
    assert_eq!(
        removed(None, failed(), clean()),
        [waiting("CVE-1", "01", "?")]
    );
    let unknown = removed(known, failed(), clean());
    assert_eq!(unknown, [waiting("CVE-1", "01", "6.8-1")]);
    // Nobody knows if the next one has the fix.
    let open = |id, day| format!("linux {id} {day} NotInSources: linux-image-2 6.8-2");
    let silent = removed(known, assessed(&["CVE-1", "CVE-3"]), failed());
    assert_eq!(silent, [open("CVE-1", "01"), open("CVE-3", "30")]);
}

/// Debian can install another build with the same name.
#[test]
fn another_build_with_the_same_name_is_an_old_version() {
    let image = ["linux-image-1", "6.8-1+deb13u1", "linux-signed"];
    for kernel in [Next, Running] {
        let machine = Machine::default().with(image, assessed(&[])).is(kernel);
        let machine = machine.replaced(Some("6.8-1"), assessed(&["CVE-1"]));
        let found = machine.evaluate(&before(&["CVE-1"])).findings;
        let expected = ["linux CVE-1 01 Installed: linux-image-1 6.8-1+deb13u1 (old 6.8-1: )"];
        assert_eq!(short(&found), expected, "{kernel:?}");
    }
}

/// A tool counts as each other package, whichever kernel runs.
#[test]
fn a_tool_of_the_kernel_has_findings_of_its_own() {
    let tool = |version| ["linux-tools-common", version, "linux"];
    let kernels = || machine(&[("1", Old, assessed(&["CVE-1"])), ("2", Next, assessed(&[]))]);
    let found = kernels()
        .with(tool("6.8-1"), assessed(&["CVE-1"]))
        .evaluate(&before(&["CVE-1"]));
    let shown = short(&found.findings);
    assert_eq!(
        shown,
        ["linux CVE-1 01 Available: linux-tools-common 6.8-1"]
    );
    let found = kernels()
        .with(tool("6.8-2"), assessed(&[]))
        .evaluate(&found.findings);
    let expected = [row("CVE-1", "01", "Installed", &["1"])];
    assert_eq!(short(&found.findings), expected);
}

#[test]
fn a_machine_has_the_restarts_of_its_facts_and_of_its_findings() {
    let mut software = Machine::software(None);
    let old = machine(&[("1", Old, assessed(&["CVE-1"])), ("2", Next, assessed(&[]))]);
    let earlier = old.evaluate(&Findings::new()).findings;
    let restart = |software: &Software, earlier: &Findings| {
        let proof = Proof::default();
        let news = News::Report(Some(&proof));
        evaluate(earlier, software, &[], source_of, news, NOW).restart
    };
    assert_eq!(restart(&software, &Findings::new()), None);
    let of_findings = restart(&software, &earlier).unwrap();
    assert_eq!(of_findings, Restart::of_kernel());
    software.restart = Some(Restart::unknown());
    let needs = |earlier: &Findings| restart(&software, earlier).unwrap().needs;
    assert_eq!(needs(&Findings::new()), Needs::Unknown);
    assert_eq!(needs(&earlier), Needs::Reboot);
}
