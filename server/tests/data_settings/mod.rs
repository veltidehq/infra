//! The settings of the Vulnerability Data that stop a start, and the limit for the memory of Grype.

use std::process::{Command, Output};

use super::{PASSWORD, TestResult, assert_stops, program, web_folder};

const DATABASE: &str = "postgres://infra@127.0.0.1:1/infra?sslmode=disable";
const MIB: u64 = 1024 * 1024;

#[test]
fn a_bad_source_or_no_grype_stops_the_start_without_its_value() -> TestResult {
    let web = web_folder("data-settings")?;
    for (name, value) in [
        (
            "INFRA_DATA_SOURCE",
            format!("https://infra:{PASSWORD}@data.example/latest.json"),
        ),
        (
            "INFRA_DATA_SOURCE",
            format!("https://data.example/latest.json?token={PASSWORD}"),
        ),
        (
            "INFRA_DATA_SOURCE",
            format!("http://{PASSWORD}.example/latest.json"),
        ),
        ("INFRA_GRYPE", format!("/no-such-folder/{PASSWORD}")),
        // Without a PATH, no name is a program.
        ("INFRA_GRYPE", String::new()),
    ] {
        let output = program(Some(DATABASE), &web).env(name, value).output()?;
        assert_stops(&output, name)?;
    }
    Ok(())
}

fn limited(memory: &str, program: &str, arguments: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_infra-server"))
        .args(["run-limited", memory, program])
        .args(arguments)
        .env_clear()
        .output()
}

/// `tail` keeps all of its input in its memory, because it cannot go back in a pipe.
#[test]
fn a_program_with_a_limit_cannot_take_more_memory() -> TestResult {
    let takes = |size: u64| {
        format!("/usr/bin/head -c {size} /dev/zero | /usr/bin/tail -c {size} | /usr/bin/wc -c")
    };
    let (limit, few, many) = ((128 * MIB).to_string(), 8 * MIB, 160 * MIB);
    let output = limited(&limit, "/bin/sh", &["-c", &takes(few)])?;
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(said.trim(), few.to_string(), "{output:?}");
    let output = limited(&limit, "/bin/sh", &["-c", &takes(many)])?;
    let said = String::from_utf8_lossy(&output.stdout);
    assert_ne!(said.trim(), many.to_string(), "the limit does nothing");
    // The control: without a small limit, the same program works.
    let output = limited(&(4096 * MIB).to_string(), "/bin/sh", &["-c", &takes(many)])?;
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(said.trim(), many.to_string(), "{output:?}");
    Ok(())
}

/// A small archive can become a very large file, on the disk of the database too.
#[test]
fn a_program_has_a_limit_for_its_files() -> TestResult {
    let output = limited(&(512 * MIB).to_string(), "/bin/bash", &["-c", "ulimit -f"])?;
    // bash counts in KiB.
    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(said.trim(), (16 * 1024 * 1024).to_string(), "{output:?}");
    Ok(())
}

#[test]
fn a_program_with_a_limit_keeps_its_code_and_one_that_does_not_start_has_another() -> TestResult {
    let limit = (512 * MIB).to_string();
    let code = |output: Output| output.status.code();
    assert_eq!(
        code(limited(&limit, "/bin/sh", &["-c", "exit 1"])?),
        Some(1)
    );
    // Not 1, which Grype gives for data that it cannot use.
    let absent = limited(&limit, "/no-such-program", &[])?;
    let said = String::from_utf8_lossy(&absent.stderr).into_owned();
    assert_eq!(code(absent), Some(126), "{said}");
    assert!(said.contains("does not start"), "{said}");
    assert_eq!(
        code(limited("many", "/bin/sh", &["-c", "exit 0"])?),
        Some(126)
    );
    Ok(())
}
