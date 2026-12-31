//! The processes of this Machine, and how many of them are virtual machines.
//! NOTE: only the name of the program of a process. Its command line and its environment can have a secret.

use procfs::ProcError;
use procfs::process::{Stat, all_processes};

use super::Error;

/// Each of these programs runs one virtual machine. Linux keeps only the first 15 bytes of a name.
const PROGRAMS: [&str; 7] = [
    "kvm",
    "qemu-kvm",
    "firecracker",
    "cloud-hypervisor",
    "VBoxHeadless",
    "VirtualBoxVM",
    "vmware-vmx",
];
/// One program for each architecture, for example `qemu-system-x86_64`.
const QEMU: &str = "qemu-system-";
const NAME_LIMIT: usize = 15;
/// The flag of a task of the kernel itself. One of them has the name `kvm` too.
const KERNEL_TASK: u32 = 0x0020_0000;

/// Also the ones in containers, because the Agent sees each process of the Machine.
pub fn virtual_machines() -> Result<u32, Error> {
    let count = all()?.filter(is_virtual_machine).count();
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

/// Each process of the Machine.
pub fn all() -> Result<impl Iterator<Item = Stat>, Error> {
    let processes = all_processes().map_err(|error| Error {
        path: "/proc",
        cause: cause(&error),
    })?;
    // A process can end while this reads.
    Ok(processes.filter_map(|process| process.and_then(|one| one.stat()).ok()))
}

fn cause(error: &ProcError) -> std::io::ErrorKind {
    match error {
        ProcError::PermissionDenied(_) => std::io::ErrorKind::PermissionDenied,
        ProcError::NotFound(_) => std::io::ErrorKind::NotFound,
        _ => std::io::ErrorKind::Other,
    }
}

/// Whether it is a program that did not end. A task of the kernel is none.
pub fn runs(process: &Stat) -> bool {
    !matches!(process.state, 'Z' | 'X') && process.flags & KERNEL_TASK == 0
}

pub fn is_virtual_machine(process: &Stat) -> bool {
    runs(process) && is_program(&process.comm)
}

fn is_program(name: &str) -> bool {
    let is_same = |program: &str| name == &program[..program.len().min(NAME_LIMIT)];
    name.starts_with(QEMU) || PROGRAMS.iter().any(|program| is_same(program))
}

#[cfg(test)]
mod tests {
    use procfs::FromRead;

    use super::*;

    /// A line of `/proc/<pid>/stat`.
    fn process(name: &str, state: char, flags: u32) -> Stat {
        let numbers = " 0".repeat(43);
        let line = format!("7 ({name}) {state} 1 7 7 0 -1 {flags}{numbers}");
        Stat::from_read(line.as_bytes()).unwrap()
    }

    #[test]
    fn each_program_that_runs_a_virtual_machine_counts() {
        for name in [
            "qemu-system-x86",
            "qemu-system-aar",
            "qemu-kvm",
            "kvm",
            "firecracker",
            "cloud-hyperviso",
            "VBoxHeadless",
        ] {
            let count = |state, flags| is_virtual_machine(&process(name, state, flags));
            assert!(count('S', 0x0040_0100), "{name}");
            assert!(!count('Z', 0), "{name} ended");
            assert!(!count('S', KERNEL_TASK), "{name} in the kernel");
        }
        for name in [
            "qemu-ga",
            "qemu-img",
            "kvm-irqfd-clean",
            "libvirtd",
            "bash",
            "",
        ] {
            assert!(!is_program(name), "{name}");
        }
    }

    #[test]
    fn this_computer_has_processes() {
        assert!(virtual_machines().is_ok());
    }
}
