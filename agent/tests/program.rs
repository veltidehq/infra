//! Starts the real program. It runs only on Linux.

use std::process::{Command, Stdio};

#[test]
fn the_program_says_its_name_and_version() -> std::io::Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_infra-agent"))
        .arg("--version")
        .output()?;
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        text,
        concat!("infra-agent ", env!("CARGO_PKG_VERSION"), "\n")
    );
    assert!(output.stderr.is_empty());
    Ok(())
}

/// Later stories let the program change its host, so it may do nothing without a known argument.
#[test]
fn the_program_does_nothing_without_a_known_argument() -> std::io::Result<()> {
    for arguments in [&[][..], &["--other"], &["--version", "--other"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_infra-agent"))
            .args(arguments)
            .output()?;
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        assert!(output.stdout.is_empty(), "{arguments:?}");
    }
    Ok(())
}

/// The words of a wrong use. NOTE: never with an address that the program accepts, because `join` then makes its folder.
fn wrong_use(arguments: &[&str]) -> std::io::Result<String> {
    let output = Command::new(env!("CARGO_BIN_EXE_infra-agent"))
        .args(arguments)
        .stdin(Stdio::null())
        .output()?;
    assert_eq!(output.status.code(), Some(1), "{} words", arguments.len());
    assert!(output.stdout.is_empty(), "{} words", arguments.len());
    Ok(String::from_utf8_lossy(&output.stderr).into_owned())
}

/// Each word can be a proof that somebody typed at the wrong place, so the program never repeats one.
#[test]
fn a_wrong_join_shows_the_usage_and_not_the_words() -> std::io::Result<()> {
    let proof = "infra-agent.do-not-repeat-me.do-not-repeat-me";
    for arguments in [
        &["join"][..],
        &["join", ""],
        &["join", proof],
        &["join", "infra.example:8443", proof],
        &["join", "--proof", proof, "infra.example:8443"],
        &["join", "do-not-repeat-me.example"],
        &["join", "https://do-not-repeat-me.example:8443"],
        &["join", "do-not-repeat-me.example:8443/agent"],
        &["join", "somebody@do-not-repeat-me.example:8443"],
        &["join", "do-not-repeat-me.example:0"],
        &["join", "do-not-repeat-me.example:99999"],
        &["Join", "do-not-repeat-me.example:8443"],
    ] {
        let said = wrong_use(arguments)?;
        let has_usage = said.contains("infra-agent join <address>");
        assert!(has_usage, "{arguments:?}: {said}");
        assert!(!said.contains("do-not-repeat-me"), "{said}");
    }
    Ok(())
}

/// NOTE: never `run` alone, because it then looks for the identity of this computer.
#[test]
fn a_wrong_run_shows_the_usage_and_not_the_words() -> std::io::Result<()> {
    for arguments in [
        &["run", "do-not-repeat-me.example:8443"][..],
        &["run", "--proof", "do-not-repeat-me"],
        &["run", ""],
        &["Run"],
        &["--run"],
    ] {
        let said = wrong_use(arguments)?;
        let has_usage = said.lines().any(|line| line.trim() == "infra-agent run");
        assert!(has_usage, "{arguments:?}: {said}");
        assert!(!said.contains("do-not-repeat-me"), "{said}");
    }
    Ok(())
}
