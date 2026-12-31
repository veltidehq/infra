//! The kernels of the RHEL family and of Amazon Linux, whose packages have one name for all versions.

use super::*;

#[test]
fn an_rpm_has_the_name_of_its_kernel_in_its_version() {
    let (old, new) = ("5.14.0-611.el9", "5.14.0-687.el9");
    let packages = [
        ["kernel", old, "kernel"],
        ["kernel-core", old, "kernel"],
        ["kernel-modules-core", old, "kernel"],
        ["kernel-core", new, "kernel"],
        ["kernel-modules-extra", new, "kernel"],
        ["kernel-devel-matched", new, "kernel"],
        ["kernel-tools", new, "kernel"],
        ["kernel-headers", new, "kernel"],
        ["kernel-core", "5.14.0-503.el9", "kernel"],
        ["kernel-64k-debug-core", "5.14.0-503.el9", "kernel"],
        ["kernelshark", new, "kernelshark"],
    ];
    let name = |version: &str, end: &str| format!("{version}.x86_64{end}");
    for end in ["", "+rt", "+64k"] {
        let (running, next) = (name(old, end), name(new, end));
        let found = kernels(&facts("rocky", &running, Some(&next), &packages));
        let expected = [
            Some(Old),
            Some(Old),
            Some(Old),
            Some(Next),
            Some(Next),
            Some(Next),
            None,
            None,
            Some(Unused),
            Some(Unused),
            None,
        ];
        assert_eq!(found.of_packages, expected, "{end}");
        assert_eq!(found.others, ["5.14.0-503.el9.x86_64"]);
    }
}

/// The names in the repositories of Rocky Linux 8 and 9, AlmaLinux 10, and UEK 7 and 8 of Oracle Linux. Several versions of the first ones
/// can be installed, and one of the last ones.
#[test]
fn each_package_with_several_versions_belongs_to_its_kernel() {
    let version = "6.12.0-1.el9uek";
    let kernel = |name: &str| {
        let packages = [
            ["kernel-uek-core", version, "kernel-uek"],
            [name, version, "kernel"],
        ];
        let next = format!("{version}.x86_64");
        kernels(&facts("ol", &next, Some(&next), &packages)).of_packages[1]
    };
    for parts in [
        "core devel devel-matched modules modules-core modules-extra modules-extra-matched modules-internal modules-partner",
        "uki-virt uki-virt-addons rt-core rt-debug-modules-extra rt-kvm 64k-debug-modules-core debug-uki-virt",
        "uek-modules-deprecated uek-modules-desktop uek-modules-extra-netfilter uek-modules-usb uek-modules-wireless",
        "uek-container uek-container-debug uek-debug-modules-core",
    ] {
        for part in parts.split(' ') {
            assert_eq!(kernel(&format!("kernel-{part}")), Some(Next), "{part}");
        }
    }
    for tool in "tools tools-libs headers cross-headers doc abi-stablelists uek-tools srpm-macros modules-extra-common".split(' ') {
        assert_eq!(kernel(&format!("kernel-{tool}")), None, "{tool}");
    }
}

#[test]
fn amazon_linux_has_the_version_in_the_name_of_the_package_too() {
    // An epoch is not in the name of a kernel.
    let packages = [
        ["kernel6.12", "1:6.12.55-74.amzn2023", "kernel6.12"],
        [
            "kernel6.12-modules-extra",
            "1:6.12.55-74.amzn2023",
            "kernel6.12",
        ],
        ["kernel", "6.1.158-180.amzn2023", "kernel"],
    ];
    let running = "6.12.55-74.amzn2023.x86_64";
    let found = kernels(&facts("amzn", running, Some(running), &packages));
    assert_eq!(found.of_packages, [Some(Next), Some(Next), Some(Unused)]);
    assert_eq!(found.others, ["6.1.158-180.amzn2023.x86_64"]);
}

#[test]
fn a_removed_package_was_a_kernel_by_its_name() {
    let was = |system: &str, package: &str, source: &str| {
        let facts = facts(system, "", None, &[]);
        was_kernel(&facts.system, package, source)
    };
    for (system, package) in [
        ("rocky", "kernel-core"),
        ("rhel", "kernel-rt-core"),
        ("ol", "kernel-uek-core"),
        ("amzn", "kernel6.12"),
        ("almalinux", "kernel-modules-extra"),
    ] {
        assert!(was(system, package, "kernel"), "{package}");
    }
    assert!(!was("rocky", "openssl-libs", "openssl"));
    assert!(!was("rocky", "kernel-tools", "kernel"));
    assert!(was("debian", "linux-image-6.12.57+deb13-amd64", "linux"));
    assert!(!was("ubuntu", "linux-tools-common", "linux"));
}
