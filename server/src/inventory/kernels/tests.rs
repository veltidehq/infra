//! Which kernel counts for each place of the next one, for the names of each distribution, and when the running one is not installed.

mod rpm;

use infra_protocol::{Fact, Reason, System};

use super::Kernel::{Candidate, Next, Old, Running, Unused};
use super::*;
use crate::inventory::Needs;

fn facts(id: &str, running: &str, next: Option<&str>, packages: &[[&str; 3]]) -> Facts {
    let architecture = if id == "ubuntu" { "amd64" } else { "x86_64" };
    let package = |[name, version, source]: &[&str; 3]| Package {
        name: (*name).to_owned(),
        version: (*version).to_owned(),
        architecture: architecture.to_owned(),
        source: (*source).to_owned(),
        source_version: (*version).to_owned(),
        module_stream: None,
        origins: Vec::new(),
        other_origins: Vec::new(),
        newer_origins: Vec::new(),
        is_held: false,
    };
    let next = next.map(str::to_owned);
    Facts {
        system: System {
            id: id.to_owned(),
            version: "9".to_owned(),
            name: String::new(),
            architecture: "x86_64".to_owned(),
            is_image_based: false,
        },
        boot_id: String::new(),
        running_kernel: running.to_owned(),
        running_kernel_version: None,
        next_kernel: next.map_or(Fact::Unknown(Reason::OwnChoice), Fact::Known),
        virtual_machines: 0,
        managed_node: None,
        repository_version: None,
        services: Fact::Unknown(Reason::Other),
        packages: Fact::Known(packages.iter().map(package).collect()),
        updates: Fact::Unknown(Reason::Other),
        package_lists_published_at: None,
        snaps: Fact::Unknown(Reason::Other),
        old_versions: Fact::Unknown(Reason::Other),
        are_removed_packages_known: false,
    }
}

/// Three kernels of Ubuntu, and what else has their source.
const UBUNTU: [[&str; 3]; 12] = [
    [
        "linux-image-7.0.0-30-generic",
        "7.0.0-30.30",
        "linux-signed",
    ],
    [
        "linux-image-7.0.0-43-generic",
        "7.0.0-43.43",
        "linux-signed",
    ],
    [
        "linux-image-unsigned-7.0.0-48-generic",
        "7.0.0-48.48",
        "linux",
    ],
    ["linux-modules-7.0.0-43-generic", "7.0.0-43.43", "linux"],
    ["linux-modules-7.0.0-48-generic", "7.0.0-48.48", "linux"],
    // A tool has no flavour in its name, and a driver has a version with its own end.
    ["linux-tools-7.0.0-48", "7.0.0-48.48", "linux"],
    [
        "linux-modules-nvidia-580-7.0.0-43-generic",
        "7.0.0-43.43+1",
        "linux-restricted-modules",
    ],
    // Its image is gone.
    ["linux-headers-7.0.0-22", "7.0.0-22.22", "linux"],
    ["linux-image-generic", "7.0.0-48.48", "linux-meta"],
    [
        "linux-image-generic-hwe-26.04",
        "7.0.0-48.48",
        "linux-meta-hwe-7.0",
    ],
    ["linux-tools-common", "7.0.0-48.48", "linux"],
    ["bash", "5.3", "bash"],
];
const V30: &str = "7.0.0-30-generic";
const V43: &str = "7.0.0-43-generic";
const V48: &str = "7.0.0-48-generic";

/// What the three images of `UBUNTU` are, and then the modules of the last two, the tool and the driver.
fn ubuntu(running: &str, next: Option<&str>) -> (Vec<Kernel>, Kernels) {
    let found = kernels(&facts("ubuntu", running, next, &UBUNTU));
    let of_kernels: Vec<_> = found.of_packages[..7].iter().flatten().copied().collect();
    // The other ones are the same in each case.
    let rest = &found.of_packages[7..];
    assert_eq!(rest, [Some(Unused), Some(Unused), Some(Unused), None, None]);
    (of_kernels, found)
}

#[test]
fn only_the_running_kernel_and_the_next_one_count() {
    let (all, found) = ubuntu(V43, Some(V48));
    assert_eq!(all, [Unused, Old, Next, Old, Next, Next, Old]);
    assert_eq!(found.others, [V30]);
    assert_eq!(found.restart, Some(Restart::of_kernel()));
    assert_eq!(found.replaced, None);

    let (all, found) = ubuntu(V48, Some(V48));
    assert_eq!(
        all,
        [Unused, Unused, Next, Unused, Next, Next, Unused],
        "after the reboot"
    );
    assert_eq!(
        (found.others, found.restart),
        (vec![V30.into(), V43.into()], None)
    );

    // Somebody chose an older one for each start.
    let (all, found) = ubuntu(V43, Some(V43));
    assert_eq!(all[1..3], [Next, Unused]);
    assert_eq!(found.restart, None);
    let (all, _) = ubuntu(V48, Some(V30));
    assert_eq!(all[..3], [Next, Unused, Old]);
}

#[test]
fn without_the_next_kernel_the_other_ones_are_candidates() {
    let (all, found) = ubuntu(V43, None);
    let expected = [
        Candidate, Running, Candidate, Running, Candidate, Candidate, Running,
    ];
    assert_eq!(all, expected);
    assert_eq!(found.others, [V30, V48]);
    assert_eq!(found.restart, None, "nobody knows it");
}

#[test]
fn the_next_kernel_can_be_no_package() {
    let (all, found) = ubuntu(V48, Some("9.9.9-own"));
    assert_eq!(all[..3], [Unused, Unused, Next]);
    assert_eq!(found.restart, Some(Restart::of_kernel()));
}

#[test]
fn a_machine_without_the_package_of_its_kernel_counts_all_of_them() {
    for (next, needs) in [
        (None, None),
        (Some("6.1-own"), None),
        (Some("6.2-own"), Some(Needs::Reboot)),
    ] {
        let found = kernels(&facts("ubuntu", "6.1-own", next, &UBUNTU));
        assert_eq!(found.of_packages, vec![None; UBUNTU.len()]);
        assert_eq!(found.restart.map(|one| one.needs), needs, "{next:?}");
        assert!(found.others.is_empty() && found.replaced.is_none());
    }
}

/// Also without the packages, the names of the two kernels say that a reboot is necessary.
#[test]
fn a_reboot_needs_no_package() {
    let mut facts = facts("ubuntu", V43, Some(V48), &[]);
    facts.packages = Fact::Unknown(Reason::Failed);
    assert_eq!(kernels(&facts).restart, Some(Restart::of_kernel()));
}

#[test]
fn a_running_kernel_that_is_not_installed_is_an_old_version() {
    let mut removed = facts("ubuntu", V30, Some(V48), &UBUNTU[1..]);
    let replaced = |facts: &Facts| kernels(facts).replaced;
    let old = |by, version: Option<&str>| {
        let version = version.map(str::to_owned);
        Some(Replaced { by, version })
    };
    assert_eq!(replaced(&removed), old(1, None));
    removed.running_kernel_version = Some("7.0.0-30.30".to_owned());
    assert_eq!(replaced(&removed), old(1, Some("7.0.0-30.30")));
    // The name of an `rpm` has its version.
    let new = [["kernel-core", "6.12.0-124.el10", "kernel"]];
    let running = "6.12.0-55.el10.x86_64";
    let removed = facts("rocky", running, Some("6.12.0-124.el10.x86_64"), &new);
    assert_eq!(replaced(&removed), old(0, Some("6.12.0-55.el10")));
    let new = [["kernel6.12", "1:6.12.55-74.amzn2023", "kernel6.12"]];
    let of_amazon = |running: &str| {
        let next = "6.12.55-74.amzn2023.x86_64";
        replaced(&facts("amzn", running, Some(next), &new))
    };
    let expected = old(0, Some("1:6.12.40-63.amzn2023"));
    assert_eq!(of_amazon("6.12.40-63.amzn2023.x86_64"), expected);
    // Another series has another source, and a kernel of the owner has a name of another form.
    for other in ["6.1.158-180.amzn2023.x86_64", "6.12-own"] {
        assert_eq!(of_amazon(other), old(0, None), "{other}");
    }
    let mut hwe = facts("ubuntu", "6.8.0-88-generic", Some(V48), &UBUNTU[1..]);
    hwe.running_kernel_version = Some("6.8.0-88.89".to_owned());
    assert_eq!(replaced(&hwe), old(1, None));
}

/// Debian can install another build with the same name.
#[test]
fn another_build_with_the_same_name_needs_a_reboot() {
    let name = "6.12.57+deb13-amd64";
    let installed = |version| {
        let image = [
            "linux-image-6.12.57+deb13-amd64",
            version,
            "linux-signed-amd64",
        ];
        let mut facts = facts("debian", name, Some(name), &[image]);
        facts.running_kernel_version = Some("6.12.57-1".to_owned());
        kernels(&facts)
    };
    for same in ["6.12.57-1", "6.12.57-1+1"] {
        let found = installed(same);
        assert_eq!((found.replaced, found.restart), (None, None), "{same}");
    }
    for other in ["6.12.57-2", "6.12.57-1+deb13u1"] {
        let found = installed(other);
        let version = Some("6.12.57-1".to_owned());
        assert_eq!(found.replaced, Some(Replaced { by: 0, version }));
        assert_eq!(found.restart, Some(Restart::of_kernel()));
        assert_eq!(found.of_packages, [Some(Next)]);
    }
}

#[test]
fn debian_has_other_metapackages() {
    let packages = [
        [
            "linux-image-6.12.48+deb13-amd64",
            "6.12.48-1",
            "linux-signed-amd64",
        ],
        [
            "linux-image-6.12.57+deb13-amd64",
            "6.12.57-1",
            "linux-signed-amd64",
        ],
        ["linux-image-amd64", "6.12.57-1", "linux-signed-amd64"],
        ["linux-image-6.12.57+deb13-amd64-dbg", "6.12.57-1", "linux"],
        ["linux-headers-6.12.48+deb13-common", "6.12.48-1", "linux"],
        ["linux-libc-dev", "6.12.57-1", "linux"],
    ];
    let (running, next) = ("6.12.48+deb13-amd64", "6.12.57+deb13-amd64");
    let found = kernels(&facts("debian", running, Some(next), &packages));
    let expected = [
        Some(Old),
        Some(Next),
        Some(Unused),
        Some(Next),
        Some(Old),
        None,
    ];
    assert_eq!(found.of_packages, expected);
    assert!(found.others.is_empty());
}

/// Two flavours have the same version, so what belongs to both of them counts with the more important one.
#[test]
fn a_part_of_two_kernels_counts_with_the_first_word() {
    let packages = [
        [
            "linux-image-7.0.0-48-lowlatency",
            "7.0.0-48.48",
            "linux-signed",
        ],
        [
            "linux-image-7.0.0-48-generic",
            "7.0.0-48.48",
            "linux-signed",
        ],
        ["linux-tools-7.0.0-48", "7.0.0-48.48", "linux"],
    ];
    let found = kernels(&facts("ubuntu", V48, Some(V48), &packages));
    assert_eq!(found.of_packages, [Some(Unused), Some(Next), Some(Next)]);
}
