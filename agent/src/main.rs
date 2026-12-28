//! The program on each Machine. Now it can join its Machine to Infra, stay connected, report what the Machine has, and
//! print its name and version.

// NOTE: only `say` and `fail` write to a person, and the log of `run` has its own file, so that no message has a proof or a key by accident.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

mod facts;
mod identity;
mod join;
mod link;
mod packages;
#[cfg(test)]
mod pretend_server;
mod program;
mod proof;
mod run;
mod service;

use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use link::Address;
use service::{START_COMMAND, Started};

const USAGE: &str = "Usage:
  echo '<proof>' | sudo infra-agent join <address>
      join this Machine to Infra. <address> is a host and a port, for example infra.example:8443.
      The proof comes only on the standard input, because other users of this Machine can see the arguments.
  infra-agent run
      stay connected to Infra and report what this Machine has. The service infra-agent does this, and join starts it. It needs root.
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
        [command] if command == "run" => {
            // NOTE: SIGTERM ends the program at once, because each write of the identity is one step.
            let Err(error) = run::run(Path::new(FOLDER)).await;
            fail(&error.to_string())
        }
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
            start_service()
        }
        Err(error) => fail(&error.to_string()),
    }
}

/// After the end of `join`, because the Agent needs the lock of the folder.
fn start_service() -> i32 {
    match service::start() {
        Started::Yes => 0,
        Started::NoSystemd => {
            say("This Machine has no systemd. Start the Agent with: infra-agent run");
            0
        }
        Started::Failed(cause) => fail(&format!(
            "The Agent does not run, because its service did not start. {cause}\nThis command starts it: {START_COMMAND}"
        )),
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
