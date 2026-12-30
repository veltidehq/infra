//! Starts Infra: reads the settings, opens the database and connects the modules.

mod access;
mod actions;
mod agentapi;
mod findings;
mod history;
mod httpapi;
mod inventory;
#[path = "main/jobs.rs"]
mod jobs;
#[path = "main/lock.rs"]
mod lock;
mod machines;
mod outbound;
mod secrets;
#[path = "main/settings.rs"]
mod settings;
mod vulndata;

use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::pin::pin;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPoolOptions};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;
use tokio_util::task::TaskTracker;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use agentapi::AgentPort;
use lock::{connect_in_time, keep_lock, lock_and_migrate};
use machines::OpenAuthority;
use secrets::MasterKey;
use settings::{read_config, read_database, setting};
use vulndata::{RUN_LIMITED, VulnerabilityData, become_program};

// Another crate of the stack: a later story calls it, and Cargo warns about an unused dependency.
use openidconnect as _;

const USAGE: &str = "Usage:
  infra-server               start the Server
  infra-server set-password  give the local account a new random password and end its sessions";

const DATABASE_LIMIT: Duration = Duration::from_secs(5);
// Shorter than the 10 s after which a container engine kills the process.
const STOP_LIMIT: Duration = Duration::from_secs(5);
/// As a shell says it. NOTE: not 1, with which Grype says that the data is not usable.
const NO_PROGRAM: i32 = 126;

fn main() {
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    // Not in the usage, because only the Server itself starts it.
    // NOTE: before the runtime, whose threads take a large part of the limit on a computer with many CPUs.
    if let [command, memory, program, arguments @ ..] = arguments.as_slice()
        && command == RUN_LIMITED
    {
        fail(&become_program(memory, program, arguments));
        std::process::exit(NO_PROGRAM);
    }
    run_command(&arguments);
}

#[tokio::main]
async fn run_command(arguments: &[OsString]) {
    let code = match arguments {
        [] => start_server().await,
        [command] if command == "set-password" => set_password().await,
        // NOTE: without the words themselves, because one of them can be a password.
        _ => fail(USAGE),
    };
    // NOTE: a return waits for a name lookup that hangs, so the process would not end in time.
    std::process::exit(code);
}

async fn start_server() -> i32 {
    log_as_json();
    let result = match use_tls_provider() {
        Ok(()) => run().await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            tracing::error!(cause = format!("{error:#}"), "Infra stops");
            1
        }
    }
}

/// Runs beside a Server: it takes no lock, runs no migration and starts no log.
async fn set_password() -> i32 {
    match save_password().await {
        Ok(()) => 0,
        Err(error) => fail(&format!("infra-server: {error:#}.")),
    }
}

fn fail(text: &str) -> i32 {
    // Nothing else can say it when the standard error is closed.
    let _ = writeln!(std::io::stderr(), "{text}");
    1
}

async fn save_password() -> Result<()> {
    use_tls_provider()?;
    let database = read_database(&setting)?;
    let mut connection = connect_in_time(database.connect()).await?;
    let password = access::set_password(&mut connection)
        .await
        .context("cannot set the password")?;
    // The new password already counts, so a closed standard error must not look like a failure.
    let _ = writeln!(
        std::io::stderr(),
        "The local account {} has a new password, and all its sessions ended. Infra shows the password only now:",
        access::LOCAL_ACCOUNT
    );
    // NOTE: not `println!`, which stops the program when the standard output is closed.
    writeln!(std::io::stdout(), "{password}")
        .context("the old password is gone, but nothing can show the new one, so run this again")
}

fn use_tls_provider() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow!("a TLS crypto provider is already installed"))
}

async fn run() -> Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let config = read_config(setting)?;
    let server = env::current_exe().context("cannot find the program of this Server")?;

    // The name is unique, so that this process recognises its own lost session.
    let lock_session = format!("infra-server-lock {}", Uuid::now_v7());
    let lock_options = config.database.clone().application_name(&lock_session);
    let (lock, authority) = tokio::select! {
        opened = open_database(&lock_options, &config.master_key) => opened?,
        () = stop_signal(&mut terminate, &mut interrupt) => return Ok(()),
    };
    // NOTE: this owns the lock until the process ends, so the lock also covers the last requests.
    let (lock_state, has_lock) = watch::channel(true);
    let mut lock_lost = pin!(keep_lock(lock, &lock_options, &lock_state));
    let pool = PgPoolOptions::new().connect_lazy_with(config.database);
    tokio::select! {
        prepared = jobs::prepare(&pool) => prepared?,
        () = stop_signal(&mut terminate, &mut interrupt) => return Ok(()),
    }
    let inserting = jobs::inserting(&pool)?;
    let data = VulnerabilityData::new(pool.clone(), inserting.clone(), config.data, server)
        .context("cannot prepare the requests to other computers")?;
    // Without this folder, Infra still runs, and each match says why it fails.
    if let Err(error) = data.empty_matching().await {
        tracing::warn!(cause = %error, "the files of older matches are still there");
    }

    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    let agent_listener = TcpListener::bind(config.agent_listen)
        .await
        .with_context(|| {
            format!(
                "cannot listen on {} of INFRA_AGENT_LISTEN",
                config.agent_listen
            )
        })?;
    let changes = TaskTracker::new();
    let agents = AgentPort::new(pool.clone(), inserting.clone(), authority, changes.clone())
        .context("cannot make the certificate of this Server")?;
    // NOTE: not before both ports are open. Else a Server that fails at each start counts as present, and no Agent can report.
    in_database_limit(machines::record_presence(&pool))
        .await
        .context("cannot record the presence of this Server")?;
    let (address, agent_listen) = (listener.local_addr()?, agent_listener.local_addr()?);
    tracing::info!(%address, %agent_listen, "Infra listens");
    let (begin_stop, stop_begins) = oneshot::channel::<()>();
    let router = httpapi::router(
        pool.clone(),
        has_lock,
        httpapi::Addresses {
            origin: config.origin,
            of_agents: config.agent_address,
        },
        &config.web,
        changes.clone(),
        data.clone(),
        inserting,
    );
    let mut work = jobs::start(&pool, findings::workers(pool.clone(), data.clone())?)?;
    let mut server = pin!(
        axum::serve(httpapi::Connections(listener), router)
            .with_graceful_shutdown(async { stop_begins.await.unwrap_or_default() })
            .into_future()
    );
    tokio::select! {
        ended = &mut server => return Ok(ended?),
        error = &mut lock_lost => return Err(error),
        never = agents.serve(agent_listener) => match never {},
        never = machines::keep_presence(&pool) => match never {},
        // NOTE: the end of this select ends a check too, and with it Grype.
        never = data.keep_current() => match never {},
        ended = work.wait() => return Err(ended.err().map_or_else(|| anyhow!("the jobs ended"), Into::into)),
        () = stop_signal(&mut terminate, &mut interrupt) => {}
    }
    drop(begin_stop);
    let finish = async {
        // Each job goes on after the next start. This also ends Grype.
        let (stopped, served) = tokio::join!(work.stop_and_cancel(), server);
        if let Err(error) = stopped {
            tracing::warn!(cause = %error, "the jobs did not stop well");
        }
        served?;
        // A change whose browser left has no connection any more, and a join ends with its answer.
        changes.close();
        changes.wait().await;
        pool.close().await;
        anyhow::Ok(())
    };
    match timeout(STOP_LIMIT, finish).await {
        Ok(finished) => finished?,
        Err(_) => tracing::warn!("a request did not end in time"),
    }
    tracing::info!("Infra stopped");
    Ok(())
}

fn log_as_json() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_env_filter(filter)
        .init();
    // Without this, a panic writes lines that are not JSON.
    std::panic::set_hook(Box::new(|panic| {
        tracing::error!(cause = %panic, "a part of Infra failed");
    }));
}

/// Also makes or checks the identity of this Server, so that no Server listens without it.
async fn open_database(
    options: &PgConnectOptions,
    key: &MasterKey,
) -> Result<(PgConnection, OpenAuthority)> {
    let mut connection = lock_and_migrate(options).await?;
    let authority = in_database_limit(machines::ensure_identity(&mut connection, key))
        .await
        .context("cannot open the identity of this Server")?;
    Ok((connection, authority))
}

async fn in_database_limit<T>(
    answer: impl Future<Output = Result<T, machines::Error>>,
) -> Result<T> {
    timeout(DATABASE_LIMIT, answer)
        .await
        .map_err(|_| anyhow!("no answer in {} s", DATABASE_LIMIT.as_secs()))
        .and_then(|answer| Ok(answer?))
}

async fn stop_signal(terminate: &mut Signal, interrupt: &mut Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("Infra got a stop signal");
}
