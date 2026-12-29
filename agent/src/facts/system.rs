//! Which system this Machine has, and if a cloud manages it as a Kubernetes node.

use std::env::consts::ARCH;
use std::fs;
use std::path::Path;

use infra_protocol::{ManagedNode, System, clean};

/// The first one that is there counts, as `os-release(5)` says.
const OS_RELEASE: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];
/// What only the image of such a node has.
const MARKS: [(&str, ManagedNode); 3] = [
    ("/etc/eks", ManagedNode::Eks),
    ("/opt/azure/containers", ManagedNode::Aks),
    ("/home/kubernetes/kube-env", ManagedNode::Gke),
];

/// Each system that starts from one image has it, for example with `rpm-ostree` or `bootc`.
const IMAGE_BASED: &str = "/run/ostree-booted";

pub fn read() -> System {
    let text = OS_RELEASE.iter().find_map(|path| fs::read(path).ok());
    let text = text.unwrap_or_default();
    system(
        &String::from_utf8_lossy(&text),
        Path::new(IMAGE_BASED).exists(),
    )
}

pub fn managed_node() -> Option<ManagedNode> {
    node_in(Path::new("/"))
}

fn node_in(root: &Path) -> Option<ManagedNode> {
    let is_there = |path: &str| root.join(path.trim_start_matches('/')).exists();
    let found = MARKS.iter().find(|(path, _)| is_there(path));
    found.map(|(_, node)| *node)
}

/// NOTE: only these three fields. A person can write other ones into the file, for example a secret.
fn system(os_release: &str, is_image_based: bool) -> System {
    let field = |name: &str| {
        // The last line counts, as in a shell.
        let mut lines = os_release.lines().rev();
        let value = lines.find_map(|line| line.trim().strip_prefix(name)?.strip_prefix('='));
        value.map(|value| clean(&unquoted(value)))
    };
    System {
        // The values that `os-release(5)` names for a missing field.
        id: field("ID").unwrap_or_else(|| "linux".to_owned()),
        version: field("VERSION_ID").unwrap_or_default(),
        name: field("PRETTY_NAME").unwrap_or_else(|| "Linux".to_owned()),
        architecture: ARCH.to_owned(),
        is_image_based,
    }
}

fn unquoted(value: &str) -> String {
    let value = value.trim();
    let within = |quote: char| value.strip_prefix(quote)?.strip_suffix(quote);
    if let Some(value) = within('\'') {
        return value.to_owned();
    }
    let mut signs = within('"').unwrap_or(value).chars();
    let mut text = String::new();
    while let Some(sign) = signs.next() {
        // A backslash stands before a sign that a shell would read.
        text.extend(if sign == '\\' {
            signs.next()
        } else {
            Some(sign)
        });
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_has_only_its_three_fields() {
        let read = |text: &str| {
            let System {
                id, version, name, ..
            } = system(text, false);
            [id, version, name]
        };
        let ubuntu = "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n\
                      VERSION=\"24.04.3\"\nID=ubuntu\nID_LIKE=debian\nSECRET=do-not-send-me\n";
        assert_eq!(read(ubuntu), ["ubuntu", "24.04", "Ubuntu 24.04.3 LTS"]);
        let odd = "ID='rocky'\nVERSION_ID=9.6\nPRETTY_NAME=\"The \\\"best\\\" \u{1b}[31m\"\n";
        assert_eq!(read(odd), ["rocky", "9.6", "The \"best\" [31m"]);
        assert_eq!(read(""), ["linux", "", "Linux"]);
        assert_eq!(system("", false).architecture, ARCH);
    }

    #[test]
    fn a_node_of_each_cloud_has_its_mark() {
        let root = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
        std::fs::create_dir(&root).unwrap();
        assert_eq!(node_in(&root), None);
        for (path, node) in [
            ("etc/eks", ManagedNode::Eks),
            ("opt/azure/containers", ManagedNode::Aks),
            ("home/kubernetes/kube-env", ManagedNode::Gke),
        ] {
            let mark = root.join(path);
            std::fs::create_dir_all(&mark).unwrap();
            assert_eq!(node_in(&root), Some(node), "{path}");
            std::fs::remove_dir(&mark).unwrap();
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
