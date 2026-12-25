//! The program on each Machine. Now it only prints its name and version.

use std::env;
use std::process::ExitCode;

// Later stories call these crates, and Cargo warns about an unused dependency.
use {infra_protocol as _, procfs as _, rcgen as _, reqwest as _, tokio as _, uuid as _};

fn main() -> ExitCode {
    let tls_provider = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if tls_provider.is_err() {
        eprintln!("a TLS crypto provider is already installed");
        return ExitCode::FAILURE;
    }
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    if arguments != ["--version"] {
        eprintln!("usage: infra-agent --version");
        return ExitCode::FAILURE;
    }
    println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    ExitCode::SUCCESS
}
