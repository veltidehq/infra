//! The Agent that runs on a Machine, with the real packages in containers that the test throws away. It runs only in CI.

mod agent_service;
#[expect(dead_code, reason = "the guard reads only a part of the contract")]
mod contract;
#[expect(dead_code, reason = "the other test program uses the rest")]
mod machine_container;
#[expect(dead_code, reason = "the other test program uses the rest")]
mod pretend_agent;
mod rpm_packages;
#[expect(
    dead_code,
    unused_imports,
    reason = "the other test program uses the rest"
)]
mod running_infra;
#[expect(dead_code, reason = "the other test program uses the rest")]
mod signer;

use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
