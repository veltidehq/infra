//! The source and the version of a kernel in the data of the vendor, and which packages bring one.

use super::*;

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
fn a_metapackage_has_the_version_of_the_kernel_that_it_brings() {
    for (version, source, expected) in [
        ("6.8.0-55.57", "linux-meta", ["linux", "6.8.0-55.57"]),
        (
            "6.8.0-55.57~22.04.1",
            "linux-meta-hwe-6.8",
            ["linux-hwe-6.8", "6.8.0-55.57~22.04.1"],
        ),
        (
            "5.15.0.217.182",
            "linux-meta",
            ["linux", "5.15.0-217.999999"],
        ),
        (
            "5.15.0.119.129~20.04.1",
            "linux-meta-hwe-5.15",
            ["linux-hwe-5.15", "5.15.0-119.999999"],
        ),
        // Nobody knows which kernel these bring.
        ("5.15.0.217", "linux-meta", ["linux-meta", "1.24.0-1"]),
        ("5.15.0.x.182", "linux-meta", ["linux-meta", "1.24.0-1"]),
    ] {
        let mut package = package("ubuntu", "22.04", version);
        package.source = source.to_owned();
        package.name = "linux-image-generic".to_owned();
        let metadata = entry(&package)["metadata"].clone();
        let found = ["source", "sourceVersion"].map(|name| metadata[name].clone());
        assert_eq!(found, expected.map(|text| json!(text)), "{version}");
        assert_eq!(metadata["version"], version);
        assert!(package.source().is_kernel);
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
        "kernel-debug-core",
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
