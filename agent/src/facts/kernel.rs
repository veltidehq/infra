//! Which kernel the next start of this Machine uses: from `grubby`, from the boot menu of GRUB or from the link of the system.
//! And the version of the package of the running one, from the kernel itself.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

use infra_protocol::{Fact, Reason, clean};

use crate::program::{Error, read_from};

/// The RHEL family and Amazon Linux have no entries in the menu file, and this program reads them.
const GRUBBY: &str = "/usr/sbin/grubby";
const DEFAULT: [&str; 1] = ["--default-kernel"];
const GRUBBY_CHOICES: &str = "/boot/grub2/grubenv";
const GRUBBY_MENU: &str = "/boot/grub2/grub.cfg";
/// `grubby` names the saved entry, also when a person changed the menu so that GRUB does not use it.
const USES_SAVED: &str = "set default=\"${saved_entry}\"";
/// `grubby` says only the folder when the menu has no entry.
const NO_FILE: [&str; 2] = ["", "/boot"];
/// The entry that repairs a system. The rest of its name is the ID of the Machine and no version.
const RESCUE: &str = "0-rescue-";
const MENU: &str = "/boot/grub/grub.cfg";
/// What `grub-reboot` and `grub-set-default` write.
const CHOICES: &str = "/boot/grub/grubenv";
const LINKS: [&str; 2] = ["/boot/vmlinuz", "/vmlinuz"];
const FILE: &str = "vmlinuz-";
/// Only a kernel of Ubuntu has it.
const SIGNATURE: &str = "/proc/version_signature";
const BUILD: &str = "/proc/sys/kernel/version";

pub async fn next() -> Fact<String> {
    match read_from(GRUBBY, &DEFAULT).await {
        Ok(file) if !NO_FILE.contains(&file.trim()) => {
            match (text_of(GRUBBY_MENU), text_of(GRUBBY_CHOICES)) {
                (Ok(menu), Ok(choices)) => {
                    of_grubby(&file, menu.as_deref(), &choices.unwrap_or_default())
                }
                _ => Fact::Unknown(Reason::Failed),
            }
        }
        Ok(_) | Err(Error::Absent) => of_files(),
        Err(Error::Failed) => Fact::Unknown(Reason::Failed),
    }
}

/// NOTE: a new build can have the same name, and then only this version says that the old one still runs.
pub fn running_version(running: &str) -> Option<String> {
    let text = |path| text_of(path).ok().flatten();
    let of_ubuntu = text(SIGNATURE).and_then(|text| of_signature(&text, running));
    let version = of_ubuntu.or_else(|| text(BUILD).and_then(|text| of_build(&text)));
    version.map(|version| clean(&version))
}

/// For example `Ubuntu 7.0.0-48.48-generic 7.0.14`, whose second word ends as the name of the running kernel.
fn of_signature(signature: &str, running: &str) -> Option<String> {
    let mut words = signature.split_whitespace();
    let version = words.nth(1).filter(|_| signature.starts_with("Ubuntu "))?;
    let flavour = running.splitn(3, '-').nth(2)?;
    let version = version.strip_suffix(flavour)?.strip_suffix('-')?;
    Some(version.to_owned())
}

/// For example `#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)`.
fn of_build(build: &str) -> Option<String> {
    let mut words = build.split_whitespace();
    words.find(|word| *word == "Debian")?;
    words.next().map(str::to_owned)
}

/// NOTE: `grubby` knows the choice for each start, and not the one for only the next start.
/// With UEFI, version 8 has its menu on another disk, so the menu can be absent here.
fn of_grubby(file: &str, menu: Option<&str>, choices: &str) -> Fact<String> {
    let uses_saved = menu.is_none_or(|menu| menu.lines().any(|line| line.trim() == USES_SAVED));
    let version = version_of(Path::new(file.trim()));
    match version.filter(|version| !version.starts_with(RESCUE)) {
        Some(version) if uses_saved && !is_chosen_once(choices) => Fact::Known(version),
        _ => Fact::Unknown(Reason::OwnChoice),
    }
}

fn is_chosen_once(choices: &str) -> bool {
    let mut entries = choices
        .lines()
        .filter_map(|line| line.strip_prefix("next_entry="));
    entries.any(|entry| !entry.is_empty())
}

fn of_files() -> Fact<String> {
    let (menu, choices) = (text_of(MENU), text_of(CHOICES));
    match (menu, choices) {
        (Ok(None), _) => LINKS
            .iter()
            .find_map(|link| version_of(&fs::read_link(link).ok()?))
            .map_or(Fact::Unknown(Reason::NoBootMenu), Fact::Known),
        (Ok(Some(menu)), Ok(choices)) => of_menu(&menu, &choices.unwrap_or_default()),
        _ => Fact::Unknown(Reason::Failed),
    }
}

/// `None` when the file is absent.
fn text_of(path: &str) -> io::Result<Option<String>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The version in the name of a kernel file, for example `6.8.0-90-generic`.
fn version_of(file: &Path) -> Option<String> {
    let version = file.file_name()?.to_str()?.strip_prefix(FILE)?;
    (!version.is_empty()).then(|| clean(version))
}

/// NOTE: GRUB starts the first entry only when nobody chose another one, for one start or for each one. This does not
/// follow such a choice, because its name can be a title, an ID or a place in a submenu.
fn of_menu(menu: &str, choices: &str) -> Fact<String> {
    let defaults = menu.lines().filter_map(|line| {
        let value = line.trim().strip_prefix("set default=")?;
        Some(value.trim_matches(['"', '\'']))
    });
    // Each menu also has the line for the choice for one start.
    let mut defaults = defaults
        .filter(|value| *value != "${next_entry}")
        .peekable();
    let is_first = defaults.peek().is_some() && defaults.all(|value| value == "0");
    if is_chosen_once(choices) || !is_first {
        return Fact::Unknown(Reason::OwnChoice);
    }
    let is_entry = |line: &&str| {
        let first = line.split_whitespace().next();
        matches!(first, Some("menuentry" | "submenu"))
    };
    let mut lines = menu.lines().skip_while(|line| !is_entry(line));
    if lines.next().is_none() {
        return Fact::Unknown(Reason::NoBootMenu);
    }
    let file = lines.take_while(|line| !is_entry(line)).find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("linux")).then(|| words.next())
    });
    // The first entry can be one that a person added: another system, or a file with another name.
    let version = file.flatten().and_then(|file| version_of(Path::new(file)));
    version.map_or(Fact::Unknown(Reason::OwnChoice), Fact::Known)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parts of a real menu of Ubuntu 26.04 that matter here.
    const MENU: &str = r#"
if [ "${next_entry}" ] ; then
   set default="${next_entry}"
   set next_entry=
   save_env next_entry
   set boot_once=true
else
   set default="0"
fi
menuentry 'Ubuntu' --class ubuntu {
	if [ x$grub_platform = xxen ]; then insmod xzio; insmod lzopio; fi
	linux	/boot/vmlinuz-7.0.0-48-generic root=UUID=do-not-send-me ro
	initrd	/boot/initrd.img-7.0.0-48-generic
}
submenu 'Advanced options for Ubuntu' {
	menuentry 'Ubuntu, with Linux 7.0.0-43-generic' {
		linux	/boot/vmlinuz-7.0.0-43-generic root=UUID=do-not-send-me ro
	}
}
"#;
    const EMPTY: &str = "# GRUB Environment Block\n##########";

    fn known(version: &str) -> Fact<String> {
        Fact::Known(version.to_owned())
    }

    #[test]
    fn the_first_entry_starts_when_nobody_chose_another_one() {
        for choices in ["", EMPTY, "next_entry=\n", "saved_entry=2\n"] {
            assert_eq!(of_menu(MENU, choices), known("7.0.0-48-generic"));
        }
        // With a file system of its own for /boot.
        let own = MENU.replace("/boot/vmlinuz", "/vmlinuz");
        assert_eq!(of_menu(&own, EMPTY), known("7.0.0-48-generic"));
    }

    #[test]
    fn another_choice_is_unknown() {
        let own_choice = Fact::Unknown(Reason::OwnChoice);
        let once = "# GRUB Environment Block\nnext_entry=1>2\n######";
        assert_eq!(of_menu(MENU, once), own_choice);
        for default in ["1", "${saved_entry}", "Ubuntu, with Linux 7.0.0-43-generic"] {
            let line = format!("set default=\"{default}\"");
            let menu = MENU.replace("set default=\"0\"", &line);
            assert_eq!(of_menu(&menu, EMPTY), own_choice, "{default}");
            // A line of a person after the one of the system.
            assert_eq!(of_menu(&format!("{MENU}{line}\n"), EMPTY), own_choice);
        }
        let own = MENU.replacen("vmlinuz-7.0.0-48-generic", "my-kernel", 1);
        assert_eq!(of_menu(&own, EMPTY), own_choice);
        // The kernel of a later entry is not the one of the next start.
        let other_system = "menuentry 'Other' {\n\tchainloader +1\n}\nmenuentry 'Ubuntu' --class";
        let other_system = MENU.replacen("menuentry 'Ubuntu' --class", other_system, 1);
        assert_eq!(of_menu(&other_system, EMPTY), own_choice);
        let without_default = MENU.replace("set default=\"0\"", "");
        assert_eq!(of_menu(&without_default, EMPTY), own_choice);
    }

    #[test]
    fn a_menu_without_linux_has_no_kernel() {
        let menu = "set default=\"0\"\n";
        assert_eq!(of_menu(menu, ""), Fact::Unknown(Reason::NoBootMenu));
    }

    #[test]
    fn grubby_names_the_kernel_of_the_chosen_entry() {
        let file = "/boot/vmlinuz-5.14.0-611.el9.x86_64\n";
        let saved = "saved_entry=an-id-5.14.0-611.el9.x86_64\nnext_entry=\n";
        let menu = MENU.replace("\"0\"", "\"${saved_entry}\"");
        let menu = Some(menu.as_str());
        for choices in ["", saved] {
            for menu in [None, menu] {
                let kernel = of_grubby(file, menu, choices);
                assert_eq!(kernel, known("5.14.0-611.el9.x86_64"));
            }
        }
        let own_choice = Fact::Unknown(Reason::OwnChoice);
        assert_eq!(of_grubby(file, menu, "next_entry=1\n"), own_choice);
        // Somebody set `GRUB_DEFAULT=0`, and then GRUB does not start the saved entry.
        assert_eq!(of_grubby(file, Some(MENU), saved), own_choice);
        for file in ["/boot/my-kernel", "/boot/vmlinuz-0-rescue-337a9d79620146d3"] {
            assert_eq!(of_grubby(file, menu, saved), own_choice, "{file}");
        }
    }

    #[test]
    fn a_kernel_of_ubuntu_or_debian_says_the_version_of_its_package() {
        let ubuntu = |signature, running| of_signature(signature, running);
        for (signature, running, expected) in [
            (
                "Ubuntu 7.0.0-48.48-generic 7.0.14\n",
                "7.0.0-48-generic",
                "7.0.0-48.48",
            ),
            (
                "Ubuntu 6.8.0-163.163~22.04.1-generic-64k 6.8.12",
                "6.8.0-163-generic-64k",
                "6.8.0-163.163~22.04.1",
            ),
        ] {
            assert_eq!(ubuntu(signature, running).as_deref(), Some(expected));
        }
        for (signature, running) in [
            ("", "7.0.0-48-generic"),
            ("Ubuntu", "7.0.0-48-generic"),
            ("Ubuntu 7.0.0-48.48-generic 7.0.14", "7.0.0-48-aws"),
            ("Ubuntu 7.0.0-48.48-generic 7.0.14", "my-kernel"),
            ("Other 7.0.0-48.48-generic 7.0.14", "7.0.0-48-generic"),
        ] {
            assert_eq!(ubuntu(signature, running), None, "{signature} {running}");
        }

        let debian = "#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)\n";
        assert_eq!(of_build(debian).as_deref(), Some("6.12.57-1"));
        let backport = "#1 SMP Debian 6.16.3-1~bpo13+1 (2025-09-21)";
        assert_eq!(of_build(backport).as_deref(), Some("6.16.3-1~bpo13+1"));
        for other in [
            "#48-Ubuntu SMP PREEMPT_DYNAMIC Wed Dec  2 13:12:37 UTC 2026",
            "#1 SMP PREEMPT_DYNAMIC Fri Nov 14 2025",
            "#1 SMP Debian",
        ] {
            assert_eq!(of_build(other), None, "{other}");
        }
    }

    #[test]
    fn a_link_names_the_version_of_its_kernel() {
        let version = |file: &str| version_of(Path::new(file));
        assert_eq!(version("boot/vmlinuz-6.12.0-1"), Some("6.12.0-1".into()));
        for file in ["vmlinuz", "vmlinuz-", "boot/bzImage", "/"] {
            assert_eq!(version(file), None, "{file}");
        }
    }
}
