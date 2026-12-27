//! Runs the command of the README that makes the master key: a second key would close the database for its Server.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The block of the README that writes `deploy/.env`.
fn command_of_the_readme() -> TestResult<String> {
    let readme = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../README.md"))?;
    let blocks = readme.split("```sh\n").skip(1);
    let blocks = blocks.filter_map(|rest| rest.split("```").next());
    let makes_a_key =
        |block: &&str| block.contains("openssl rand") && block.contains("deploy/.env");
    let found: Vec<_> = blocks.filter(makes_a_key).collect();
    let [command] = found[..] else {
        return Err(format!("{} blocks of the README make a key", found.len()).into());
    };
    Ok(command.to_owned())
}

/// No message has the text of the file, because CodeQL refuses a secret in the output of a test too.
#[test]
fn the_command_of_the_readme_makes_one_master_key() -> TestResult {
    let command = command_of_the_readme()?;
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("readme-{}", Uuid::now_v7()));
    let file = folder.join("deploy/.env");
    for (name, before) in [
        ("no file", None),
        // Without a line end, as some editors save it.
        ("another setting", Some("INFRA_URL=https://infra.example")),
        ("an empty key", Some("INFRA_MASTER_KEY=\n")),
    ] {
        std::fs::create_dir_all(folder.join("deploy"))?;
        if let Some(text) = before {
            std::fs::write(&file, text)?;
            std::fs::set_permissions(&file, PermissionsExt::from_mode(0o644))?;
        }
        let run = || {
            Command::new("sh")
                .args(["-c", &command])
                .current_dir(&folder)
                .status()
        };
        assert!(run()?.success(), "{name}");
        let text = std::fs::read_to_string(&file)?;
        let keeps_the_rest = text.starts_with(before.unwrap_or_default());
        assert!(keeps_the_rest, "{name}: the command changed another line");
        // Compose takes the last line of a setting.
        let mut keys = text
            .lines()
            .filter_map(|line| line.strip_prefix("INFRA_MASTER_KEY="));
        let key = keys.next_back().ok_or("no key")?;
        assert_eq!(STANDARD.decode(key)?.len(), 32, "{name}");
        assert!(keys.all(str::is_empty), "{name}: more than one key");
        let mode = std::fs::metadata(&file)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");

        assert!(run()?.success(), "{name}");
        let is_same = std::fs::read_to_string(&file)? == text;
        assert!(is_same, "{name}: a second run changed the file");
        std::fs::remove_dir_all(&folder)?;
    }
    Ok(())
}

/// Without a key, an empty line would look like a setting, and the next run would not repair it.
#[test]
fn the_command_of_the_readme_writes_nothing_without_openssl() -> TestResult {
    let command = command_of_the_readme()?;
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("readme-{}", Uuid::now_v7()));
    let programs = folder.join("programs");
    std::fs::create_dir_all(folder.join("deploy"))?;
    std::fs::create_dir_all(&programs)?;
    let openssl = programs.join("openssl");
    std::fs::write(&openssl, "#!/bin/sh\nexit 1\n")?;
    std::fs::set_permissions(&openssl, PermissionsExt::from_mode(0o755))?;
    let path = std::env::var("PATH")?;
    let status = Command::new("sh")
        .args(["-c", &command])
        .env("PATH", format!("{}:{path}", programs.display()))
        .current_dir(&folder)
        .status()?;
    assert!(!status.success(), "the command hides the failure");
    assert!(!folder.join("deploy/.env").exists(), "a file without a key");
    Ok(std::fs::remove_dir_all(&folder)?)
}
