//! The program on each Machine. Now it can only join its Machine to Infra, and print its name and version.

// NOTE: only `say` and `fail` write to a person, so that no message has a proof or a key by accident.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

mod identity;
mod join;
mod link;
#[cfg(test)]
mod pretend_server;
mod proof;

use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

// Later stories call this crate, and Cargo warns about an unused dependency.
use procfs as _;

use link::Address;

const USAGE: &str = "Usage:
  echo '<proof>' | sudo infra-agent join <address>
      join this Machine to Infra. <address> is a host and a port, for example infra.example:8443.
      The proof comes only on the standard input, because other users of this Machine can see the arguments.
  infra-agent --version";
/// Only root can read it.
const FOLDER: &str = "/var/lib/infra-agent";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let code = match arguments.as_slice() {
        [one] if one == "--version" => {
            say(concat!(
                env!("CARGO_PKG_NAME"),
                " ",
                env!("CARGO_PKG_VERSION")
            ));
            0
        }
        [command, address] if command == "join" => join_infra(address).await,
        _ => fail(USAGE),
    };
    // NOTE: a return waits for a name lookup that hangs, so the command would not end in time.
    std::process::exit(code);
}

async fn join_infra(address: &OsString) -> i32 {
    let Some(address) = address.to_str().and_then(Address::read) else {
        return fail(USAGE);
    };
    match join::join(Path::new(FOLDER), &address, std::io::stdin().lock()).await {
        Ok(name) => {
            say(&format!("This Machine joined Infra as {name}."));
            0
        }
        Err(error) => fail(&error.to_string()),
    }
}

/// NOTE: not `println!`, which stops the program when nobody reads its output.
fn say(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// NOTE: never with a word of the arguments or of the standard input, because it can be a proof.
fn fail(text: &str) -> i32 {
    let _ = writeln!(std::io::stderr(), "{text}");
    1
}
