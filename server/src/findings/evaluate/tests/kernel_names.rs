//! The names of the kernels, which two modules must know in the same way.

use super::*;
use crate::inventory::Kernel::Next;

/// `inventory` says which kernel a package is, and `vulndata` which package brings one. Both must know the same names.
#[test]
fn each_next_kernel_is_one_that_the_data_asks_for() {
    for (id, version, kernel, name) in [
        (
            "ubuntu",
            "7.0.0-48.48",
            "7.0.0-48-generic",
            "linux-image-7.0.0-48-generic",
        ),
        (
            "ubuntu",
            "7.0.0-48.48",
            "7.0.0-48-generic",
            "linux-image-unsigned-7.0.0-48-generic",
        ),
        (
            "debian",
            "6.1-1",
            "6.1-amd64",
            "linux-image-6.1-amd64-unsigned",
        ),
        ("rocky", "6.12-1", "6.12-1.x86_64", "kernel-core"),
        ("rocky", "6.12-1", "6.12-1.x86_64+rt", "kernel-rt-core"),
        (
            "rocky",
            "6.12-1",
            "6.12-1.x86_64+debug",
            "kernel-debug-core",
        ),
        (
            "rocky",
            "6.12-1",
            "6.12-1.x86_64+64k",
            "kernel-64k-debug-core",
        ),
        ("ol", "6.12-1", "6.12-1.x86_64", "kernel-uek-core"),
        ("amzn", "1:6.12-1", "6.12-1.x86_64", "kernel6.12"),
    ] {
        let facts = serde_json::json!({
            "system": {"id": id, "version": "9", "name": "", "architecture": "x86_64"},
            "boot_id": "", "running_kernel": kernel, "next_kernel": {"state": "known", "value": kernel},
            "virtual_machines": 0, "managed_node": null, "services": {"state": "unknown", "value": "failed"},
            "snaps": {"state": "unknown", "value": "failed"}, "updates": {"state": "unknown", "value": "failed"},
            "packages": {"state": "known", "value": [{"name": name, "version": version, "architecture": "x86_64",
                "source": "linux", "module_stream": null, "origins": [], "other_origins": [], "is_held": false}]},
        });
        let facts: infra_protocol::Facts = serde_json::from_value(facts).unwrap();
        let software = Software::from(facts);
        let image = &software.installed.as_ref().unwrap()[0];
        assert_eq!(image.kernel, Some(Next), "{name}");
        let source = crate::vulndata::source_in_data(&software.system, &image.package);
        assert!(source.is_kernel, "{name}");
    }
}
