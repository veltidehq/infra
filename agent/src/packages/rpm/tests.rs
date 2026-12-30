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
            let texts = [
                &one.name,
                &one.version,
                &one.architecture,
                &one.source,
                &one.source_version,
            ];
            (
                texts.map(String::as_str),
                one.module_stream.as_deref(),
                origins,
            )
        })
        .collect();
    let rocky = "Rocky Enterprise Software Foundation";
    let kernel = |version| ["kernel-core", version, "x86_64", "kernel", version];
    let nginx = [
        "nginx-filesystem",
        "1:1.24.0-5.module+el9",
        "noarch",
        "nginx",
        // Without the epoch, because the name of the source file has none.
        "1.24.0-5.module+el9",
    ];
    let expected = [
        (
            ["bash", "5.1.8-9.el9", "x86_64", "bash", "5.1.8-9.el9"],
            None,
            vec![rocky],
        ),
        (nginx, Some("nginx:1.24"), vec![rocky]),
        (kernel("5.14.0-570.el9"), None, vec![rocky]),
        (kernel("5.14.0-611.el9"), None, vec![rocky]),
        (["local", "1-1", "", "", ""], None, vec![]),
        // The Agent takes the tab out of the text.
        (
            ["odd", "1-1", "noarch", "odd-tools", "1-1"],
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
        "bash\tx86_64\t5.1.8-9.el9\tbash-5.1.8-9.el9.src.rpm\tRocky\n\
         kernel-core\tx86_64\t5.14.0-620.el9\tkernel-5.14.0-620.el9.src.rpm\tA vendor\twith a tab\n",
        Some("bash\tx86_64\t5.1.8-9.el9\tbash-5.1.8-9.el9.src.rpm\tRocky\n"),
        Some("kernel-core.x86_64  5.14.0-620.el9  baseos\n"),
    );
    let offers = said.offers();
    let expected = Update {
        name: "kernel-core".to_owned(),
        architecture: "x86_64".to_owned(),
        version: "5.14.0-620.el9".to_owned(),
        source: "kernel".to_owned(),
        source_version: "5.14.0-620.el9".to_owned(),
        origins: vec!["A vendorwith a tab".to_owned()],
    };
    assert_eq!(updates(&installed, &offers), Fact::Known(vec![expected]));
    // Somebody excluded the kernel, so each of its versions is held.
    let packages = packages(&installed, Some(&offers), &nothing_locked());
    let held = packages.iter().filter(|one| one.is_held);
    let held: Vec<_> = held.map(|one| one.name.as_str()).collect();
    assert_eq!(held, ["kernel-core", "kernel-core"]);
}

/// For example with a priority: the update comes from one repository, and another one has a higher version.
#[test]
fn an_update_that_is_not_the_newest_version_has_no_source() {
    let newest = "bash\tx86_64\t7-1\tbash-7-1.src.rpm\tRocky\n";
    let said = dnf::Said::with(newest, Some(newest), Some("bash.x86_64  6-1  baseos\n"));
    let Fact::Known(updates) = updates(&read_installed(SAID), &said.offers()) else {
        panic!("the updates failed");
    };
    let expected = Update {
        name: "bash".to_owned(),
        architecture: "x86_64".to_owned(),
        version: "6-1".to_owned(),
        source: String::new(),
        source_version: String::new(),
        origins: Vec::new(),
    };
    assert_eq!(updates, [expected]);
}

#[test]
fn the_file_of_a_source_has_its_name_and_its_version() {
    for (file, expected) in [
        ("perl-5.32.1-481.el9.src.rpm", ("perl", "5.32.1-481.el9")),
        (
            "java-1.8.0-openjdk-1.8.0-2.src.rpm",
            ("java-1.8.0-openjdk", "1.8.0-2"),
        ),
        ("own-1-2.nosrc.rpm", ("own", "1-2")),
        ("own-1.src.rpm", ("own-1.src.rpm", "")),
        ("own", ("own", "")),
    ] {
        assert_eq!(source_of(file), expected, "{file}");
    }
}

#[test]
fn without_each_answer_of_dnf_the_updates_failed() {
    let said = dnf::Said::with(
        "bash\tx86_64\t6-1\tbash-6-1.src.rpm\tRocky\n",
        None,
        Some(""),
    );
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
