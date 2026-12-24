//! Starts the real program. It runs only on Linux.

use std::process::Command;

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
