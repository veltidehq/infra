//! Which kernel the next start of this Machine uses, from the boot menu of GRUB or from the link of the system.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

use infra_protocol::{Fact, Reason, clean};

const MENU: &str = "/boot/grub/grub.cfg";
/// What `grub-reboot` and `grub-set-default` write.
const CHOICES: &str = "/boot/grub/grubenv";
const LINKS: [&str; 2] = ["/boot/vmlinuz", "/vmlinuz"];
const FILE: &str = "vmlinuz-";

pub fn next() -> Fact<String> {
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
    let is_chosen_once = choices.lines().any(|line| {
        line.strip_prefix("next_entry=")
            .is_some_and(|entry| !entry.is_empty())
    });
    let defaults = menu.lines().filter_map(|line| {
        let value = line.trim().strip_prefix("set default=")?;
        Some(value.trim_matches(['"', '\'']))
    });
    // Each menu also has the line for the choice for one start.
    let mut defaults = defaults
        .filter(|value| *value != "${next_entry}")
        .peekable();
    let is_first = defaults.peek().is_some() && defaults.all(|value| value == "0");
    if is_chosen_once || !is_first {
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
    fn a_link_names_the_version_of_its_kernel() {
        let version = |file: &str| version_of(Path::new(file));
        assert_eq!(version("boot/vmlinuz-6.12.0-1"), Some("6.12.0-1".into()));
        for file in ["vmlinuz", "vmlinuz-", "boot/bzImage", "/"] {
            assert_eq!(version(file), None, "{file}");
        }
    }
}
