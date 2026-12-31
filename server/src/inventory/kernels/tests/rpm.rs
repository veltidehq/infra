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
    // Amazon Linux has the version in the name of the package too, and an epoch is not in the name of a kernel.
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
