//! Which packages are in one part, and that no package is in two of them. The tests with PostgreSQL run Grype.

use super::*;

fn package(name: &str, source: &str, version: &str) -> Package {
    let system = System {
        id: "ubuntu".to_owned(),
        version: "24.04".to_owned(),
        name: String::new(),
        architecture: String::new(),
        is_image_based: false,
    };
    let package = infra_protocol::Package {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: "amd64".to_owned(),
        source: source.to_owned(),
        source_version: version.to_owned(),
        module_stream: None,
        origins: Vec::new(),
        other_origins: Vec::new(),
        newer_origins: Vec::new(),
        is_held: false,
    };
    Package::new(&system, &package)
}

#[test]
fn a_part_is_small_and_has_one_release_and_the_kernels_are_last() {
    let mut all: Vec<_> = (0..300)
        .map(|number| package(&format!("a{number}"), "a", "1"))
        .collect();
    all.extend((0..3).map(|number| package(&format!("b{number}"), "b", "1+esm1")));
    all.extend((0..5).map(|number| package(&format!("c{number}"), "linux-signed", "1")));
    all.push(package("d", "kernel", "1+esm1"));
    all.extend((0..260).map(|number| package(&format!("e {number}"), "a", "1")));
    let mut sizes = Vec::new();
    while !all.is_empty() {
        let part = choose(all.iter());
        assert!(!part.is_empty());
        let release = &part[0].release;
        if part[0].decided().is_none() {
            assert!(part.iter().all(|one| one.release == *release));
        }
        assert!(
            part.iter()
                .all(|one| one.is_kernel() == part[0].is_kernel())
        );
        all.retain(|one| !part.contains(one));
        sizes.push((part.len(), part[0].name.chars().next().unwrap()));
    }
    // The ones that Grype never gets need no limit.
    let expected = [
        (260, 'e'),
        (250, 'a'),
        (50, 'a'),
        (3, 'b'),
        (4, 'c'),
        (1, 'c'),
        (1, 'd'),
    ];
    assert_eq!(sizes, expected);
}

#[test]
fn a_part_keeps_its_packages_until_each_half_ends() {
    let matching = Arc::new(Matching::default());
    let packages: Vec<_> = (0..5)
        .map(|number| package(&format!("a{number}"), "a", "1"))
        .collect();
    let (version, other) = (Uuid::now_v7(), Uuid::now_v7());
    let part = matching.take(version, packages.clone());
    // Another job can have the same packages for newer data.
    let newer = matching.take(other, packages.clone());
    assert_eq!(matching.taken().len(), 10);
    let [first, second] = part.halves();
    assert_eq!((first.packages.len(), second.packages.len()), (2, 3));
    assert_eq!(matching.taken().len(), 10);
    drop(first);
    assert_eq!(matching.taken().len(), 8);
    assert!(!matching.taken().contains(&(version, packages[0].key())));
    assert!(matching.taken().contains(&(version, packages[2].key())));
    drop((second, newer));
    assert!(matching.taken().is_empty());
}
