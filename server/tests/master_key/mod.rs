//! The master key: a start without a usable one stops before the database and names the setting, never its value.

use std::ffi::OsStr;
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use uuid::Uuid;

use crate::{TestResult, assert_stops, count_connections, program, web_folder};

/// `length` random bytes in base64. A master key has 32.
/// Made at run time, because CodeQL refuses a secret in the code of a test too.
fn random_key(length: usize) -> TestResult<String> {
    let mut bytes = vec![0; length];
    aws_lc_rs::rand::fill(&mut bytes)?;
    Ok(STANDARD.encode(bytes))
}

const KEY: &str = "INFRA_MASTER_KEY";
const KEY_FILE: &str = "INFRA_MASTER_KEY_FILE";

/// The program stops before it asks the database, and its one log line names each of `settings` and the `problem`.
/// The line has no word of `hidden`: a value can be the key, and a path says where a key is. Gives the line.
fn assert_key_stops(
    name: &str,
    settings: &[(&str, &str)],
    problem: &str,
    hidden: &[&str],
) -> TestResult<String> {
    let database = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("postgres://infra@{}/infra", database.local_addr()?);
    let mut program = program(Some(&url), &web_folder("master-key")?);
    program.env_remove(KEY).envs(settings.iter().copied());
    let begin = Instant::now();
    let output = program.output()?;
    assert_stops(&output, problem).map_err(|error| format!("{name}: {error}"))?;
    let log = String::from_utf8_lossy(&output.stdout).into_owned();
    // The line names the setting that has the problem, and the other one only when it is a part of the problem.
    let names_the_file = settings.is_empty() || settings.iter().any(|one| one.0 == KEY_FILE);
    assert!(log.contains(KEY), "{name}: {log}");
    assert_eq!(log.contains(KEY_FILE), names_the_file, "{name}: {log}");
    // The messages give only the position, because CodeQL refuses a secret in the output of a test too.
    for (position, word) in hidden.iter().enumerate() {
        assert!(word.len() >= 8, "{name}: word {position} is too short");
        assert!(!log.contains(word), "{name}: the log has word {position}");
    }
    // A Server that goes on asks the database, and waits 5 s for it.
    assert_eq!(count_connections(database)?, 0, "{name}");
    assert!(begin.elapsed() < Duration::from_secs(3), "{name}");
    Ok(log)
}

/// A file with `text` in a folder of this test. Gives its path.
fn key_file(text: &str) -> TestResult<String> {
    let path = web_folder("master-key-files")?.join(format!("key-{}", Uuid::now_v7()));
    std::fs::write(&path, text)?;
    Ok(path.to_str().ok_or("the path is no text")?.to_owned())
}

#[test]
fn a_start_without_a_usable_master_key_names_the_setting() -> TestResult {
    // No key: the line says what Infra needs, and names the other setting too.
    let missing = "INFRA_MASTER_KEY is missing";
    let needs = assert_key_stops("no setting", &[], missing, &[])?;
    let says_what_it_needs = needs.contains("32") && needs.contains("base64");
    assert!(says_what_it_needs, "{needs}");
    let empty = [(KEY, ""), (KEY_FILE, "")];
    assert_key_stops("two empty settings", &empty, missing, &[])?;

    // A key that Infra cannot use: only exactly 32 bytes in base64 pass.
    let no_base64 = format!("not-base64-{}!", Uuid::now_v7());
    let unusable = [
        ("no base64", no_base64),
        ("31 bytes", random_key(31)?),
        ("33 bytes", random_key(33)?),
    ];
    for (name, value) in &unusable {
        assert_key_stops(name, &[(KEY, value)], "32 bytes", &[value])?;
        let file = key_file(value)?;
        assert_key_stops(name, &[(KEY_FILE, &file)], "32 bytes", &[value, &file])?;
    }

    // Exactly one of the two settings, also when both have the same good key.
    let good = random_key(32)?;
    let file = key_file(&good)?;
    let both = [(KEY, good.as_str()), (KEY_FILE, file.as_str())];
    assert_key_stops("both settings", &both, "both", &[&good, &file])?;

    // A file that Infra cannot read: no file is there, or the path is a folder.
    let folder = web_folder("master-key-files")?;
    let nowhere = folder.join(format!("no-file-{}", Uuid::now_v7()));
    for (name, path) in [("no file", &nowhere), ("a folder", &folder)] {
        let path = path.to_str().ok_or("the path is no text")?;
        assert_key_stops(name, &[(KEY_FILE, path)], "cannot read", &[path])?;
    }
    assert_text_that_is_not_utf_8_is_not_missing()?;
    assert_a_good_master_key_passes()
}

/// The 32 bytes without base64 are a likely mistake, and "is missing" would send the person to another problem.
fn assert_text_that_is_not_utf_8_is_not_missing() -> TestResult {
    let web = web_folder("master-key-bytes")?;
    let bytes = OsStr::from_bytes(b"\xff\xfe-no-text");
    let good = random_key(32)?;
    let starts: [(&[(&str, &OsStr)], &str); 3] = [
        (&[(KEY, bytes)], "INFRA_MASTER_KEY does not have 32 bytes"),
        (&[(KEY_FILE, bytes)], "INFRA_MASTER_KEY_FILE names a file"),
        (&[(KEY, good.as_ref()), (KEY_FILE, bytes)], "both"),
    ];
    for (settings, problem) in starts {
        let mut program = program(Some("postgres://infra@127.0.0.1:1/infra"), &web);
        program.env_remove(KEY).envs(settings.iter().copied());
        assert_stops(&program.output()?, problem)?;
    }
    Ok(())
}

/// A good key passes the check of the settings, so the start goes on to the database, which is not there.
fn assert_a_good_master_key_passes() -> TestResult {
    let web = web_folder("master-key-good")?;
    let database = "postgres://infra@127.0.0.1:1/infra?sslmode=disable";
    let good = random_key(32)?;
    // Space around the key is permitted, because an editor adds a line end to a file.
    let around = format!("  {good}\n");
    let file = key_file(&around)?;
    let empty = OsStr::new("");
    let starts: [&[(&str, &OsStr)]; 4] = [
        &[(KEY, around.as_ref())],
        &[(KEY_FILE, file.as_ref())],
        // An empty setting is no setting, as a container engine gives it for a name without a value.
        &[(KEY, good.as_ref()), (KEY_FILE, empty)],
        &[(KEY, empty), (KEY_FILE, file.as_ref())],
    ];
    for settings in starts {
        let mut program = program(Some(database), &web);
        program.env_remove(KEY).envs(settings.iter().copied());
        let output = program.output()?;
        assert_stops(&output, "cannot connect to the database")?;
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(!log.contains(&good), "the log has the master key");
    }
    Ok(())
}
