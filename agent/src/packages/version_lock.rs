//! The packages that somebody locked to a version with the plugin `versionlock` of `dnf`.

use std::fs;
use std::io::ErrorKind;

use tracing::warn;

const SETTINGS: &str = "/etc/dnf/plugins/versionlock.conf";
/// `plugins=0` in it switches each plugin off.
const SETTINGS_OF_DNF: &str = "/etc/dnf/dnf.conf";
const SECTION: &str = "[main]";
const OFF: [&str; 4] = ["0", "false", "no", "off"];
/// Before a pattern for versions that nobody may install.
const EXCLUDED: char = '!';

/// The patterns of the lock file. Without the plugin there is none.
#[derive(Default)]
pub struct VersionLock {
    locked: Vec<Vec<char>>,
    excluded: Vec<Vec<char>>,
}

/// Each text by which a pattern can name one version of a package.
pub struct Names {
    package: Vec<char>,
    all: [Vec<char>; 8],
}

impl Names {
    /// `version` has its epoch only when it is not 0.
    pub fn of(name: &str, architecture: &str, version: &str) -> Self {
        let (epoch, version) = version.split_once(':').unwrap_or(("0", version));
        let (number, _) = version.rsplit_once('-').unwrap_or((version, ""));
        let all = [
            name.to_owned(),
            format!("{name}.{architecture}"),
            format!("{name}-{number}"),
            format!("{name}-{version}"),
            format!("{name}-{version}.{architecture}"),
            format!("{name}-{epoch}:{number}"),
            format!("{name}-{epoch}:{version}"),
            format!("{name}-{epoch}:{version}.{architecture}"),
        ];
        Self {
            package: signs(name),
            all: all.map(|one| signs(&one)),
        }
    }
}

impl VersionLock {
    pub fn read() -> Self {
        let (settings, of_dnf) = (text_of(SETTINGS), text_of(SETTINGS_OF_DNF));
        let list = list_in(&settings, &of_dnf).map(text_of);
        Self::of(&list.unwrap_or_default())
    }

    fn of(list: &str) -> Self {
        let mut lock = Self::default();
        let lines = list.lines().map(str::trim);
        for line in lines.filter(|line| !line.is_empty() && !line.starts_with('#')) {
            match line.strip_prefix(EXCLUDED) {
                Some(pattern) => lock.excluded.push(signs(pattern)),
                None => lock.locked.push(signs(line)),
            }
        }
        lock
    }

    /// `newest` is the newest version that somebody offers.
    pub fn holds(&self, installed: &Names, newest: Option<&Names>) -> bool {
        let names = |pattern: &Vec<char>, names: &Names| {
            let mut all = names.all.iter();
            all.any(|name| fits(pattern, name))
        };
        let is_locked = |pattern| {
            names(pattern, installed) || is_for_another_version(pattern, &installed.package)
        };
        let is_excluded = |pattern| newest.is_some_and(|newest| names(pattern, newest));
        self.locked.iter().any(is_locked) || self.excluded.iter().any(is_excluded)
    }
}

/// An absent file is empty.
fn text_of(path: &str) -> String {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => {
            if error.kind() != ErrorKind::NotFound {
                warn!(path, cause = %error.kind(), "the Agent cannot read the version lock");
            }
            String::new()
        }
    }
}

/// The path of the lock file. `None` when the plugin is off, here or with all others in the settings of `dnf`.
fn list_in<'a>(settings: &'a str, of_dnf: &str) -> Option<&'a str> {
    let is_on = |value: Option<&str>| {
        value.is_none_or(|value| !OFF.contains(&value.to_ascii_lowercase().as_str()))
    };
    (is_on(setting(of_dnf, "plugins")) && is_on(setting(settings, "enabled")))
        .then(|| setting(settings, "locklist"))?
}

/// The last value with this name in the main section.
fn setting<'a>(settings: &'a str, name: &str) -> Option<&'a str> {
    let lines = settings.lines().map(str::trim);
    let lines = lines.skip_while(|line| *line != SECTION).skip(1);
    let lines = lines.take_while(|line| !line.starts_with('['));
    let values = lines.filter_map(|line| line.split_once('='));
    let values = values.filter(|(one, _)| one.trim() == name);
    values.last().map(|(_, value)| value.trim())
}

/// A lock such as `nginx-2:1.20.1-32.el9.*` also holds a package with another version, because `dnf` then offers only the
/// one of the lock. NOTE: at most one `-` after the name, between the version and the release. Else `java-1.8.0-openjdk-1.8.0.1-1`
/// would also lock a package `java`.
fn is_for_another_version(pattern: &[char], name: &[char]) -> bool {
    let is_dash = |sign: &&char| **sign == '-';
    let mut dashes = pattern.iter().enumerate().filter(|(_, sign)| **sign == '-');
    dashes.any(|(place, _)| {
        let version = &pattern[place + 1..];
        version.first().is_some_and(char::is_ascii_digit)
            && version.iter().filter(is_dash).count() <= 1
            && fits(&pattern[..place], name)
    })
}

fn signs(text: &str) -> Vec<char> {
    text.chars().collect()
}

/// Whether the whole text fits a pattern with `*`, `?` and `[…]`, as `fnmatch(3)` says it.
/// NOTE: only the last `*` can take more signs, so a pattern with many of them is not slow.
fn fits(pattern: &[char], text: &[char]) -> bool {
    let (mut at, mut read) = (0, 0);
    let mut last_star = None;
    while let Some(sign) = text.get(read) {
        if pattern.get(at) == Some(&'*') {
            at += 1;
            last_star = Some((at, read));
        } else if let Some(length) = length_of_fit(&pattern[at..], *sign) {
            at += length;
            read += 1;
        } else if let Some((after, start)) = last_star {
            (at, read) = (after, start + 1);
            last_star = Some((at, read));
        } else {
            return false;
        }
    }
    pattern[at..].iter().all(|sign| *sign == '*')
}

/// How many signs at the start of the pattern stand for `sign`, or nothing when it does not fit.
fn length_of_fit(pattern: &[char], sign: char) -> Option<usize> {
    let (first, rest) = pattern.split_first()?;
    let set = (*first == '[').then(|| set_in(rest)).flatten();
    if let Some(set) = set {
        let (is_not, signs) = match set {
            ['!' | '^', signs @ ..] => (true, signs),
            signs => (false, signs),
        };
        // With both brackets.
        return (contains(signs, sign) != is_not).then_some(set.len() + 2);
    }
    (*first == '?' || *first == sign).then_some(1)
}

/// What stands before the `]`. One directly at the start is a sign of the set.
fn set_in(rest: &[char]) -> Option<&[char]> {
    let start = usize::from(matches!(rest.first(), Some('!' | '^')));
    let mut ends = rest.iter().enumerate().skip(start + 1);
    let (end, _) = ends.find(|(_, sign)| **sign == ']')?;
    Some(&rest[..end])
}

fn contains(set: &[char], sign: char) -> bool {
    match set {
        [first, '-', last, rest @ ..] => (*first..=*last).contains(&sign) || contains(rest, sign),
        [first, rest @ ..] => *first == sign || contains(rest, sign),
        [] => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With the installed `nginx-core-2:1.20.1-32.el9.x86_64`.
    fn is_held(list: &str, newest: Option<&str>) -> bool {
        let names = |version| Names::of("nginx-core", "x86_64", version);
        let newest = newest.map(names);
        VersionLock::of(list).holds(&names("2:1.20.1-32.el9"), newest.as_ref())
    }

    #[test]
    fn a_line_locks_each_package_that_it_names() {
        for line in [
            "nginx-core-2:1.20.1-32.el9.*",
            "nginx-core",
            "nginx-core.x86_64",
            "nginx-core-1.20.1",
            "nginx-core-1.20.1-32.el9",
            "nginx-core-1.20.1-32.el9.x86_64",
            "nginx-core-2:1.20.1",
            "nginx-*",
            "ngin?-core",
            "nginx-[a-d]ore",
            // Another version, also one that nobody has.
            "nginx-core-1.24.0-1.el9",
            "nginx-core-2:1.20.1-20.el9.*",
            "nginx-core-0:1.18*",
            "nginx-*-1.24.0-1.el9.x86_64",
            "  nginx-core  ",
            "# a comment\n\nbash\nnginx-core",
        ] {
            assert!(is_held(line, None), "{line}");
        }
        for line in [
            "",
            "#nginx-core",
            "nginx",
            "nginx-1.20.1-32.el9",
            "nginx-core-debuginfo",
            "nginx-core.i686",
            "nginx-core-filesystem-1.20.1-32.el9",
            "core",
        ] {
            assert!(!is_held(line, None), "{line}");
        }
    }

    #[test]
    fn a_name_with_a_number_is_no_version() {
        let java = Names::of("java", "x86_64", "1-1");
        let line = "java-1.8.0-openjdk-1:1.8.0.432-1.el9.*";
        assert!(!VersionLock::of(line).holds(&java, None));
        let openjdk = Names::of("java-1.8.0-openjdk", "x86_64", "1:1.8.0.442-1.el9");
        assert!(VersionLock::of(line).holds(&openjdk, None));
        // `dnf versionlock add` writes the epoch 0 too.
        let bash = Names::of("bash", "x86_64", "5.1.8-9.el9");
        assert!(VersionLock::of("bash-0:5.1.8-9.el9.*").holds(&bash, None));
    }

    #[test]
    fn an_excluded_version_holds_only_when_it_is_the_newest() {
        let line = "!nginx-core-2:1.20.1-33*";
        assert!(is_held(line, Some("2:1.20.1-33.el9")));
        assert!(!is_held(line, Some("2:1.20.1-34.el9")));
        assert!(!is_held(line, None));
        assert!(!is_held(
            "!nginx-core-2:1.20.1-32*",
            Some("2:1.20.1-34.el9")
        ));
        assert!(is_held("!nginx-core", Some("2:1.20.1-34.el9")));
    }

    #[test]
    fn a_plugin_that_is_off_has_no_lock_file() {
        let settings = |enabled: &str| format!("[main]\n{enabled}\nlocklist = /a/list\n");
        for on in ["", "enabled = 1", "enabled=True", "#enabled = 0"] {
            for of_dnf in ["", "[main]\nplugins=1\n", "[other]\nplugins=0\n"] {
                assert_eq!(list_in(&settings(on), of_dnf), Some("/a/list"), "{on}");
            }
            assert_eq!(list_in(&settings(on), "[main]\nplugins=0\n"), None);
        }
        for off in [
            "enabled = 0",
            "enabled=False",
            "enabled = no",
            "enabled = OFF",
        ] {
            assert_eq!(list_in(&settings(off), ""), None, "{off}");
        }
        assert_eq!(list_in("", ""), None);
        assert_eq!(list_in("[main]\nenabled = 1\n", ""), None);
        assert_eq!(list_in("[main]\n[other]\nlocklist = /a/list\n", ""), None);
    }

    #[test]
    fn a_pattern_fits_as_in_a_shell() {
        let fits = |pattern: &str, text: &str| fits(&signs(pattern), &signs(text));
        for (pattern, text) in [
            ("", ""),
            ("*", ""),
            ("a*c*", "abcbcd"),
            ("*b?", "abab1"),
            ("[!a-c]x", "dx"),
            ("[^a]", "b"),
            ("[]a]", "]"),
            ("[a-]", "-"),
            ("[a", "[a"),
        ] {
            assert!(fits(pattern, text), "{pattern} {text}");
        }
        for (pattern, text) in [
            ("", "a"),
            ("a", ""),
            ("a", "ab"),
            ("?", ""),
            ("a*c", "abcd"),
            ("[a-c]", "d"),
            ("[!a-c]", "b"),
            ("[a]", "[a]"),
        ] {
            assert!(!fits(pattern, text), "{pattern} {text}");
        }
        let slow = "*a".repeat(60) + "b";
        assert!(!fits(&slow, &"a".repeat(5_000)));
    }
}
