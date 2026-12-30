//! Which data belongs to a package, which text Grype never gets, and what stands in the input.

use super::*;

fn system(id: &str, version: &str) -> System {
    System {
        id: id.to_owned(),
        version: version.to_owned(),
        name: "A system".to_owned(),
        architecture: "x86_64".to_owned(),
        is_image_based: false,
    }
}

fn package(id: &str, version: &str, package_version: &str) -> Package {
    let package = infra_protocol::Package {
        name: "nginx-core".to_owned(),
        version: package_version.to_owned(),
        architecture: "x86_64".to_owned(),
        source: "nginx".to_owned(),
        source_version: "1.24.0-1".to_owned(),
        module_stream: None,
        origins: Vec::new(),
        other_origins: Vec::new(),
        newer_origins: Vec::new(),
        is_held: false,
    };
    Package::new(&system(id, version), &package)
}

#[test]
fn each_package_has_the_release_of_its_data() {
    for (id, version, package_version, expected) in [
        ("ubuntu", "24.04", "1-1", "ubuntu 24.04"),
        ("ubuntu", "22.04", "1-1ubuntu1+esm1", "ubuntu 22.04+esm"),
        ("ubuntu", "28.04", "1-1", "ubuntu 28.04"),
        ("debian", "12", "1-1+deb12u1", "debian 12"),
        ("debian", "12.5", "1-1", "debian 12"),
        ("debian", "13", "1-1esm1", "debian 13"),
        ("rocky", "9.4", "1-1.el9_4", "rocky 9"),
        ("almalinux", "8.10", "1-1.el8", "almalinux 8"),
        ("ol", "9.9", "1-1.el9", "ol 9"),
        ("amzn", "2023", "1-1.amzn2023", "amzn 2023"),
        ("rhel", "9", "1-1.el9", "rhel 9"),
        ("rhel", "9.4", "3.0.7-29.el9_4.2", "rhel 9.4+eus"),
        ("rhel", "9.4", "3.0.7-29.el9_4", "rhel 9.4+eus"),
        ("rhel", "9.4", "1-5.module+el9.4.0+21950", "rhel 9.4+eus"),
        ("rhel", "10.0", "1-1.el10_0.3", "rhel 10.0+eus"),
        // A build of all updates, of another version, and a version without extended updates.
        ("rhel", "9.4", "1-1.el9", "rhel 9"),
        ("rhel", "9.4", "1-1.el9_2", "rhel 9"),
        ("rhel", "9.5", "1-1.el9_5", "rhel 9"),
        ("rhel", "8.1", "1-1.el8_10", "rhel 8"),
        ("rhel", "8.10", "1-1.el8_10", "rhel 8"),
        ("rhel", "8.1", "1-1.module+el8.10.0+1", "rhel 8"),
    ] {
        let package = package(id, version, package_version);
        let name = format!("{id} {version} {package_version}");
        assert_eq!(package.release.text(), expected, "{name}");
        assert_eq!(package.decided(), None, "{name}");
    }
}

/// With an empty version, Grype would use the data of each release.
#[test]
fn a_release_without_a_clear_version_has_no_data() {
    for (id, version) in [
        ("debian", ""),
        ("debian", "."),
        ("debian", "testing"),
        ("ubuntu", ""),
        ("ubuntu", "24"),
        ("ubuntu", "24."),
        ("ubuntu", "24..04"),
        ("ubuntu", "24.04+esm"),
        ("ubuntu", "24.04; id"),
        ("rhel", ".9"),
        ("fedora", "43"),
    ] {
        let package = package(id, version, "1-1");
        assert_eq!(package.decided(), Some(State::NoData), "{id} {version}");
        assert!(!package.release.text().contains(' '), "{id} {version}");
    }
}

#[test]
fn grype_never_gets_a_text_with_another_sign() {
    let good = || package("ubuntu", "24.04", "1:1.2.3-4ubuntu5.6~22.04+a^b_c");
    type Change = fn(&mut Package, String);
    let changes: [Change; 5] = [
        |one, text| one.name = text,
        |one, text| one.version = text,
        |one, text| one.architecture = text,
        |one, text| one.source = text,
        |one, text| one.source_version = text,
    ];
    let bad = [
        "",
        "a b",
        "a\"b",
        "a'b",
        "{{.Env}}",
        "../../etc/passwd",
        "/etc/passwd",
        "-c",
        ".a",
        "a\\b",
        "a;b",
        "$(id)",
        "a\u{e9}",
        "a%n",
    ];
    let bad = bad.map(str::to_owned).into_iter().chain(["a".repeat(256)]);
    for text in bad {
        for (place, change) in changes.iter().enumerate() {
            let mut package = good();
            change(&mut package, text.clone());
            assert_eq!(
                package.decided(),
                Some(State::MatchFailed),
                "{place} {text}"
            );
        }
        let mut package = good();
        package.module_stream = Some(format!("nginx:{text}"));
        assert_eq!(package.decided(), Some(State::MatchFailed), "{text}");
    }
    for (stream, expected) in [
        ("nginx:1.24", None),
        ("nginx", Some(State::MatchFailed)),
        ("nginx:1:2", Some(State::MatchFailed)),
    ] {
        let mut package = good();
        package.module_stream = Some(stream.to_owned());
        assert_eq!(package.decided(), expected, "{stream}");
    }
    for change in changes {
        let mut package = good();
        change(&mut package, "a".repeat(255));
        assert_eq!(package.decided(), None);
    }
}

#[test]
fn each_part_of_a_package_is_in_its_key() {
    let first = || package("rhel", "9.4", "1-1.el9");
    let mut all = vec![first(), package("rhel", "9.4", "1-1.el9_4")];
    all.push(package("rocky", "9.4", "1-1.el9"));
    type Change = fn(&mut Package);
    let changes: [Change; 6] = [
        |one| one.name.push('a'),
        |one| one.architecture.push('a'),
        |one| one.source.push('a'),
        |one| one.source_version.push('a'),
        |one| one.module_stream = Some(String::new()),
        |one| (one.source, one.source_version) = ("nginx1".to_owned(), ".24.0-1".to_owned()),
    ];
    for change in changes {
        let mut package = first();
        change(&mut package);
        all.push(package);
    }
    let keys: std::collections::BTreeSet<_> = all.iter().map(Package::key).collect();
    assert_eq!(keys.len(), all.len());
    // The minor version of the system alone changes nothing.
    assert_eq!(first().key(), package("rhel", "9.6", "1-1.el9").key());
}

fn entry(package: &Package) -> Value {
    let input = package.release.input(std::slice::from_ref(package));
    let artifacts = input["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), 3);
    for (place, name) in CONTROLS.iter().enumerate() {
        let control = &artifacts[place];
        let expected = (&json!(place.to_string()), &json!(name));
        assert_eq!((&control["id"], &control["name"]), expected);
        assert!(control["version"].as_str().unwrap().starts_with('0'));
    }
    assert_eq!(artifacts[2]["id"], "2");
    assert_eq!(input["distro"]["id"], package.release.system);
    assert_eq!(input["distro"]["versionID"], json!(package.release.version));
    artifacts[2].clone()
}

#[test]
fn an_rpm_has_its_source_and_its_module_in_the_input() {
    let mut package = package("rocky", "9.4", "1:1.24.0-1.module+el9");
    let label = |package: &Package| entry(package)["metadata"]["modularityLabel"].clone();
    // Not `null`, which would be each stream.
    assert_eq!(label(&package), "");
    package.module_stream = Some("nginx:1.24".to_owned());
    assert_eq!(label(&package), "nginx:1.24");
    let entry = entry(&package);
    assert_eq!(entry["version"], "1:1.24.0-1.module+el9");
    assert_eq!(entry["metadata"]["sourceRpm"], "nginx-1.24.0-1.src.rpm");
}

/// The vendors have no data for the signed source of a kernel.
#[test]
fn a_kernel_image_has_the_source_of_its_kernel() {
    let source = |id: &str, source: &str| {
        let mut package = package(id, "13", "6.12.100-1");
        package.source = source.to_owned();
        package.source_version = "6.12.100+1".to_owned();
        assert_eq!(package.is_kernel(), source.starts_with("linux"));
        let metadata = entry(&package)["metadata"].clone();
        let texts = ["source", "sourceVersion"].map(|name| metadata[name].as_str());
        texts.map(|text| text.unwrap_or_default().to_owned())
    };
    let signed = "6.12.100-1";
    for (name, expected) in [
        ("linux-signed-amd64", ["linux", signed]),
        ("linux-signed-arm64", ["linux", signed]),
        ("linux-signed", ["linux", signed]),
        ("linux-signed-hwe-6.8", ["linux-hwe-6.8", signed]),
        ("linux-signed-aws", ["linux-aws", signed]),
        ("linux", ["linux", "6.12.100+1"]),
        ("linux-meta", ["linux", signed]),
        ("linux-meta-hwe-6.8", ["linux-hwe-6.8", signed]),
        ("nginx", ["nginx", "6.12.100+1"]),
    ] {
        assert_eq!(source("debian", name), expected, "{name}");
    }
    assert_eq!(
        source("rocky", "linux-signed"),
        ["", ""],
        "an rpm has another entry"
    );
}

/// On 22.04, the version of the metapackage is another one than the version of its kernel.
#[test]
fn a_metapackage_with_a_version_of_its_own_is_no_kernel_of_the_data() {
    for (version, expected) in [
        ("6.8.0-55.57", "linux"),
        ("6.8.0-55.57~22.04.1", "linux"),
        ("5.15.0.91.88", "linux-meta"),
    ] {
        let mut package = package("ubuntu", "24.04", version);
        package.source = "linux-meta".to_owned();
        package.name = "linux-image-generic".to_owned();
        let source = package.source();
        assert_eq!((&*source.name, source.is_kernel), (expected, true));
    }
}

#[test]
fn only_some_packages_of_a_kernel_bring_it() {
    let brings = |id: &str, name: &str| {
        let mut package = package(id, "9", "1-1");
        package.name = name.to_owned();
        package.source().is_kernel
    };
    for name in ["linux-image-6.8.0-55-generic", "linux-image-amd64"] {
        assert!(brings("debian", name), "{name}");
    }
    for name in [
        "linux-libc-dev",
        "linux-headers-generic",
        "linux-tools-common",
        "linux-base",
        "kernel",
    ] {
        assert!(!brings("debian", name), "{name}");
    }
    for name in [
        "kernel",
        "kernel-core",
        "kernel-rt-core",
        "kernel-uek",
        "kernel-64k-core",
        "kernel6.12",
    ] {
        assert!(brings("rocky", name), "{name}");
    }
    for name in [
        "kernel-headers",
        "kernel-tools",
        "kernel-tools-libs",
        "kernel-srpm-macros",
        "kernelshark",
        "kernel6.12-devel",
    ] {
        assert!(!brings("rocky", name), "{name}");
    }
}

#[test]
fn only_a_channel_has_extended_updates() {
    for (id, version, package_version, expected) in [
        ("ubuntu", "20.04", "1-1", false),
        ("ubuntu", "20.04", "1-1+esm1", true),
        ("rhel", "9.4", "1-1.el9_4", true),
        ("rhel", "9.4", "1-1.el9", false),
        ("debian", "", "1-1esm", false),
    ] {
        let package = package(id, version, package_version);
        assert_eq!(package.release.has_extended_updates(), expected, "{id}");
    }
}
