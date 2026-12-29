//! Tests with lines as the real `rpm` and `dnf` print them. The tests in containers and virtual machines run them.

use super::*;

const SAID: &str = "gpg-pubkey\t0\t350d275d\t6279464b\t(none)\t(none)\t(none)\t(none)
bash\t0\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\t(none)\tRocky Enterprise Software Foundation
nginx-filesystem\t1\t1.24.0\t5.module+el9\tnoarch\tnginx-1.24.0-5.module+el9.src.rpm\tnginx:1.24:9040020240905:9\tRocky Enterprise Software Foundation
kernel-core\t0\t5.14.0\t570.el9\tx86_64\tkernel-5.14.0-570.el9.src.rpm\t(none)\tRocky Enterprise Software Foundation
kernel-core\t0\t5.14.0\t611.el9\tx86_64\tkernel-5.14.0-611.el9.src.rpm\t(none)\tRocky Enterprise Software Foundation
local\t0\t1\t1\t(none)\t(none)\t(none)\t(none)
odd\t0\t1\t1\tnoarch\todd-tools-1-1.src.rpm\t(none)\tA vendor\twith a tab
no line of rpm
";

fn nothing_locked() -> VersionLock {
    VersionLock::default()
}

#[test]
fn each_package_has_what_rpm_says() {
    let packages = packages(&read_installed(SAID), None, &nothing_locked());
    let found: Vec<_> = packages
        .iter()
        .map(|one| {
            let origins: Vec<_> = one.origins.iter().map(String::as_str).collect();
            let texts = [&one.name, &one.version, &one.architecture, &one.source];
            (
                texts.map(String::as_str),
                one.module_stream.as_deref(),
                origins,
            )
        })
        .collect();
    let rocky = "Rocky Enterprise Software Foundation";
    let kernel = |version| ["kernel-core", version, "x86_64", "kernel"];
    let nginx = [
        "nginx-filesystem",
        "1:1.24.0-5.module+el9",
        "noarch",
        "nginx",
    ];
    let expected = [
        (["bash", "5.1.8-9.el9", "x86_64", "bash"], None, vec![rocky]),
        (nginx, Some("nginx:1.24"), vec![rocky]),
        (kernel("5.14.0-570.el9"), None, vec![rocky]),
        (kernel("5.14.0-611.el9"), None, vec![rocky]),
        (["local", "1-1", "", ""], None, vec![]),
        // The Agent takes the tab out of the text.
        (
            ["odd", "1-1", "noarch", "odd-tools"],
            None,
            vec!["A vendorwith a tab"],
        ),
    ];
    assert_eq!(found, expected);
    assert!(packages.iter().all(|one| one.other_origins.is_empty()));
    assert!(packages.iter().all(|one| !one.is_held));
}

#[test]
fn several_versions_of_a_package_have_one_update() {
    let installed = read_installed(SAID);
    let said = dnf::Said::with(
        "bash\tx86_64\t5.1.8-9.el9\nkernel-core\tx86_64\t5.14.0-620.el9\n",
        Some("bash\tx86_64\t5.1.8-9.el9\n"),
        Some("kernel-core.x86_64  5.14.0-620.el9  baseos\n"),
    );
    let offers = said.offers();
    let expected = Update {
        name: "kernel-core".to_owned(),
        architecture: "x86_64".to_owned(),
        version: "5.14.0-620.el9".to_owned(),
    };
    assert_eq!(updates(&installed, &offers), Fact::Known(vec![expected]));
    // Somebody excluded the kernel, so each of its versions is held.
    let packages = packages(&installed, Some(&offers), &nothing_locked());
    let held = packages.iter().filter(|one| one.is_held);
    let held: Vec<_> = held.map(|one| one.name.as_str()).collect();
    assert_eq!(held, ["kernel-core", "kernel-core"]);
}

#[test]
fn without_each_answer_of_dnf_the_updates_failed() {
    let said = dnf::Said::with("bash\tx86_64\t6-1\n", None, Some(""));
    let updates = updates(&read_installed(SAID), &said.offers());
    assert_eq!(updates, Fact::Unknown(Reason::Failed));
}

#[test]
fn the_chosen_repository_version_comes_before_the_one_of_the_system() {
    let release =
        "system-release\t0\t2023.12.20261219\t0.amzn2023\tnoarch\t(none)\t(none)\tAmazon Linux\n";
    let release = read_installed(release);
    let version = |chosen, installed| repository_version(chosen, installed);
    assert_eq!(version("", &release).as_deref(), Some("2023.12.20261219"));
    assert_eq!(version("\n", &release).as_deref(), Some("2023.12.20261219"));
    assert_eq!(version("latest\n", &release).as_deref(), Some("latest"));
    let other = version("2023.9.20250929\nmore", &release);
    assert_eq!(other.as_deref(), Some("2023.9.20250929"));
    assert_eq!(version("", &read_installed(SAID)), None);
}
