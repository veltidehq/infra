//! The two settings of the Agent port. A person pastes the address into a shell as root, so it has no other text.

use crate::{PASSWORD, TestResult, assert_stops, program, web_folder};

const LISTEN: &str = "INFRA_AGENT_LISTEN";
const ADDRESS: &str = "INFRA_AGENT_ADDRESS";
/// Nothing listens there, so a start with good settings ends here.
const DATABASE: &str = "postgres://infra@127.0.0.1:1/infra?sslmode=disable";
const GOES_ON: &str = "cannot connect to the database";

fn assert_start(setting: &str, value: &str, cause: &str) -> TestResult {
    let web = web_folder("agent-port")?;
    let output = program(Some(DATABASE), &web).env(setting, value).output()?;
    assert_stops(&output, cause).map_err(|error| format!("{setting} {value:?}: {error}").into())
}

#[test]
fn an_agent_port_that_is_no_address_stops_the_start() -> TestResult {
    for good in ["127.0.0.1:0", "0.0.0.0:8443", "[::]:8443"] {
        assert_start(LISTEN, good, GOES_ON)?;
    }
    for bad in ["localhost:8443", "127.0.0.1", "8443", "127.0.0.1:99999"] {
        assert_start(LISTEN, bad, LISTEN)?;
    }
    // `assert_stops` also fails when the log has the value.
    assert_start(LISTEN, PASSWORD, LISTEN)
}

#[test]
fn an_agent_address_that_no_agent_can_use_stops_the_start() -> TestResult {
    // An empty setting is no setting, as Compose gives it.
    for good in [
        "",
        "infra.example:8443",
        "10.1.2.3:9443",
        "[2001:db8::1]:8443",
    ] {
        assert_start(ADDRESS, good, GOES_ON)?;
    }
    for bad in [
        "infra.example",
        "infra.example:",
        "infra.example:0",
        "infra.example:99999",
        ":8443",
        "https://infra.example:8443",
        "infra.example:8443/agent",
        "admin@infra.example:8443",
        "infra.example:8443 ",
        // Each of these would run another command on the Machine.
        "infra.example:8443; id",
        "$(id):8443",
        "`id`:8443",
        "infra.example:8443\nid",
        "infra'example:8443",
    ] {
        assert_start(ADDRESS, bad, ADDRESS)?;
    }
    assert_start(ADDRESS, PASSWORD, ADDRESS)
}
