//! The replaced files whose code a process still runs. It reads only the names of the files and when each one was replaced.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use infra_protocol::clean;

use super::{Error, processes};

/// Linux adds it to the path of a file that has no name any more. An update removes the name of each file that it replaces.
const DELETED: &str = " (deleted)";
const FIRST_PROCESS: i32 = 1;

/// A replaced file in one process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsedFile {
    pub path: String,
    /// In seconds since 1970. `None` when Linux does not say it, for example to an Agent in a container.
    pub replaced_at: Option<i64>,
    pub process: String,
    pub service: Option<String>,
    pub runs_virtual_machines: bool,
    pub is_first_process: bool,
}

/// The parts of a process that say whether its files are the ones of the Machine.
struct Place {
    /// The device and the number of its root folder.
    root: Option<(u64, u64)>,
    mounts: Option<PathBuf>,
}

/// NOTE: a process that ends, or whose files nobody can read, is not there.
pub fn replaced() -> Result<Vec<UsedFile>, Error> {
    let first = Place::of(FIRST_PROCESS);
    if first.root.is_none() {
        return Err(Error {
            path: "/proc/1/root",
            cause: std::io::ErrorKind::PermissionDenied,
        });
    }
    let mut used = Vec::new();
    let mut with_virtual_machines = BTreeSet::new();
    for process in processes::all()?.filter(processes::runs) {
        let service = unit_of(&read(process.pid, "cgroup"));
        if processes::is_virtual_machine(&process) {
            with_virtual_machines.extend(service.clone());
        }
        let maps = read(process.pid, "maps");
        let files = replaced_in(&maps);
        // Most processes have none, and then nobody needs their root.
        let place = (!files.is_empty()).then(|| Place::of(process.pid));
        let Some(place) = place.filter(|place| place.has_files_of(&first)) else {
            continue;
        };
        for (addresses, path) in files {
            let file = fs::metadata(format!("/proc/{}/map_files/{addresses}", process.pid)).ok();
            let is_other = |file: &fs::Metadata| {
                let folder = Path::new(path).parent().map(fs::metadata);
                let folder = folder.and_then(Result::ok).map(|folder| folder.dev());
                !is_of_machine(file.dev(), file.uid(), folder)
            };
            if place.mounts != first.mounts && file.as_ref().is_some_and(is_other) {
                continue;
            }
            used.push(UsedFile {
                path: path.to_owned(),
                // NOTE: the last change of a file without a name is the moment in which it lost the name.
                replaced_at: file.map(|file| file.ctime()),
                process: clean(&process.comm),
                service: service.clone(),
                runs_virtual_machines: false,
                is_first_process: process.pid == FIRST_PROCESS,
            });
        }
    }
    for one in &mut used {
        let service = one.service.as_ref();
        one.runs_virtual_machines = service.is_some_and(|one| with_virtual_machines.contains(one));
    }
    Ok(used)
}

impl Place {
    fn of(process: i32) -> Self {
        let root = fs::metadata(format!("/proc/{process}/root"));
        Self {
            root: root.ok().map(|root| (root.dev(), root.ino())),
            mounts: fs::read_link(format!("/proc/{process}/ns/mnt")).ok(),
        }
    }

    /// Each other process has a container image as its root. A service in a `chroot` still has the mounts of the Machine.
    fn has_files_of(&self, first: &Self) -> bool {
        self.root.is_some() && self.root == first.root
            || self.mounts.is_some() && self.mounts == first.mounts
    }
}

fn read(process: i32, file: &str) -> String {
    let content = fs::read(format!("/proc/{process}/{file}")).unwrap_or_default();
    String::from_utf8_lossy(&content).into_owned()
}

/// The addresses and the path of each replaced file with code, for example
/// `7f01-7f02 r-xp 00000000 08:01 42   /usr/lib/libssl.so.3 (deleted)`.
fn replaced_in(maps: &str) -> Vec<(String, &str)> {
    let file = |line| {
        let (addresses, rest) = str::split_once(line, ' ')?;
        let (permissions, rest) = rest.split_once(' ')?;
        let path = &rest[rest.find('/')?..];
        let path = path.strip_suffix(DELETED)?;
        permissions
            .contains('x')
            .then(|| (name_of(addresses), path))
    };
    maps.lines().filter_map(file).collect()
}

/// The name of the addresses in `map_files`, which has no zeros before a number.
fn name_of(addresses: &str) -> String {
    let numbers = addresses.split('-').map(|one| one.trim_start_matches('0'));
    numbers.collect::<Vec<_>>().join("-")
}

/// Whether a file of a process with its own mounts is on the disk of the Machine, where `folder` is the device of its folder.
/// NOTE: any person can mount a folder over one of the Machine for a process, and then the path of a file there says nothing.
fn is_of_machine(device: u64, owner: u32, folder: Option<u64>) -> bool {
    owner == 0 && folder == Some(device)
}

/// The first service in the path of the control group, so an application of a person has the one of the login session.
fn unit_of(cgroup: &str) -> Option<String> {
    let path = |line| {
        let (_, rest) = str::split_once(line, ':')?;
        let (kind, path) = rest.split_once(':')?;
        ["", "name=systemd"].contains(&kind).then_some(path)
    };
    let mut parts = cgroup
        .lines()
        .filter_map(path)
        .flat_map(|path| path.split('/'));
    parts.find(|part| part.ends_with(".service")).map(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_replaced_file_with_code_counts() {
        let maps = "\
55d0c0a00000-55d0c0a20000 r--p 00000000 08:01 11                         /usr/sbin/nginx
55d0c0a20000-55d0c0b00000 r-xp 00020000 08:01 11                         /usr/sbin/nginx
0040a000-0040b000 r-xp 00000000 08:01 12                                 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
7f0100000000-7f0100001000 rw-p 00000000 08:01 12                         /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
7f0200000000-7f0200001000 r--s 00000000 00:01 13                         /dev/zero (deleted)
7f0300000000-7f0300001000 r-xs 00000000 00:01 14                         /memfd:a name (deleted)
7f0400000000-7f0400001000 rwxp 00000000 00:00 0
7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0                          [vdso]
";
        let expected = [
            ("40a000-40b000", "/usr/lib/x86_64-linux-gnu/libssl.so.3"),
            ("7f0300000000-7f0300001000", "/memfd:a name"),
        ];
        let expected = expected.map(|(addresses, path)| (addresses.to_owned(), path));
        assert_eq!(replaced_in(maps), expected);
        assert_eq!(replaced_in(""), []);
        assert_eq!(replaced_in("no line of maps (deleted)\n"), []);
    }

    #[test]
    fn a_process_has_the_first_service_of_its_control_group() {
        for (cgroup, expected) in [
            ("0::/system.slice/nginx.service\n", Some("nginx.service")),
            (
                "0::/system.slice/system-getty.slice/getty@tty1.service",
                Some("getty@tty1.service"),
            ),
            (
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
                Some("user@1000.service"),
            ),
            (
                "0::/system.slice/libvirtd.service/a/b",
                Some("libvirtd.service"),
            ),
            // Version 1, and both versions together.
            (
                "12:pids:/other.service\n1:name=systemd:/system.slice/cron.service\n",
                Some("cron.service"),
            ),
            (
                "1:name=systemd:/system.slice/cron.service\n0::/\n",
                Some("cron.service"),
            ),
            (
                "0::/user.slice/user-0.slice/session-1.scope\n1:name=systemd:/x.scope",
                None,
            ),
            ("0::/init.scope", None),
            ("", None),
        ] {
            assert_eq!(unit_of(cgroup).as_deref(), expected, "{cgroup}");
        }
    }

    #[test]
    fn a_process_with_an_image_as_its_root_has_other_files() {
        let place = |root: Option<(u64, u64)>, mounts: Option<&str>| Place {
            root,
            mounts: mounts.map(PathBuf::from),
        };
        let first = place(Some((1, 2)), Some("mnt:[1]"));
        // systemd gives many services mounts of their own, for example with `PrivateTmp`.
        assert!(place(Some((1, 2)), Some("mnt:[2]")).has_files_of(&first));
        assert!(place(Some((1, 77)), Some("mnt:[1]")).has_files_of(&first));
        assert!(!place(Some((5, 2)), Some("mnt:[2]")).has_files_of(&first));
        assert!(!place(None, None).has_files_of(&first));
        assert!(!place(None, None).has_files_of(&place(None, None)));
    }

    #[test]
    fn a_folder_that_somebody_mounted_over_one_of_the_machine_does_not_count() {
        assert!(is_of_machine(1, 0, Some(1)));
        assert!(!is_of_machine(2, 0, Some(1)), "another disk");
        assert!(!is_of_machine(1, 1000, Some(1)), "the file of a person");
        assert!(!is_of_machine(1, 0, None), "no such folder");
    }
}
