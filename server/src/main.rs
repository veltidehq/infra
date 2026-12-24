mod httpapi;

use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPoolOptions, PgSslMode};
use sqlx::{ConnectOptions, Connection};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{oneshot, watch};
use tokio::time::{sleep, timeout};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

// The other crates of the stack: later stories call them, and Cargo warns about an unused dependency.
use {
    infra_protocol as _, jiff as _, openidconnect as _, rcgen as _, reqwest as _, riverqueue as _,
    tokio_rustls as _, x509_parser as _,
};

const DATABASE_LIMIT: Duration = Duration::from_secs(5);
// Shorter than the 10 s after which a container engine kills the process.
const STOP_LIMIT: Duration = Duration::from_secs(5);

/// The key of the advisory lock that only one Server can hold. A changed key lets two versions run together.
const LOCK_KEY: i64 = 0x494E_4652;
const LOCK_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const LOCK_ANSWER_LIMIT: Duration = Duration::from_secs(2);
/// PostgreSQL ends the session about 25 s after the host of the Server disappears, and the lock with it.
const LOCK_KEEPALIVE: &str = "SET tcp_keepalives_idle = 10; \
    SET tcp_keepalives_interval = 5; SET tcp_keepalives_count = 3";
const LOCK_HELD_BY_SESSION: &str = "SELECT EXISTS (SELECT 1 FROM pg_locks \
    JOIN pg_stat_activity USING (pid) WHERE locktype = 'advisory' AND granted AND application_name = $1)";

/// The parameters that sqlx knows. It ignores any other one, for example a misspelt `sslmode`, and logs its value.
const DATABASE_PARAMETERS: [&str; 18] = [
    "application_name",
    "dbname",
    "host",
    "hostaddr",
    "options",
    "password",
    "port",
    "ssl-ca",
    "ssl-cert",
    "ssl-key",
    "ssl-mode",
    "ssl-root-cert",
    "sslcert",
    "sslkey",
    "sslmode",
    "sslrootcert",
    "statement-cache-capacity",
    "user",
];

struct Config {
    database: PgConnectOptions,
    listen: SocketAddr,
    web: PathBuf,
}

enum LockAttempt {
    Taken(PgConnection),
    /// PostgreSQL has not yet ended the lost session of this process, so no other Server can have the lock.
    HeldByLostSession,
    HeldByAnotherServer,
}

#[tokio::main]
async fn main() {
    let tls_provider = rustls::crypto::aws_lc_rs::default_provider().install_default();
    log_as_json();

    let result = match tls_provider {
        Ok(()) => run().await,
        Err(_) => Err(anyhow!("a TLS crypto provider is already installed")),
    };
    let code = match result {
        Ok(()) => 0,
        Err(error) => {
            tracing::error!(cause = format!("{error:#}"), "Infra stops");
            1
        }
    };
    // NOTE: a return waits for a name lookup that hangs, so the process would not end in time.
    std::process::exit(code);
}

async fn run() -> Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let config = read_config(|name| env::var(name).ok())?;

    // The name is unique, so that this process recognises its own lost session.
    let lock_session = format!("infra-server-lock {}", Uuid::now_v7());
    let lock_options = config.database.clone().application_name(&lock_session);
    let lock = tokio::select! {
        lock = lock_and_migrate(&lock_options) => lock?,
        () = stop_signal(&mut terminate, &mut interrupt) => return Ok(()),
    };
    // NOTE: this owns the lock until the process ends, so the lock also covers the last requests.
    let (lock_state, has_lock) = watch::channel(true);
    let mut lock_lost = pin!(keep_lock(lock, &lock_options, &lock_state));
    let pool = PgPoolOptions::new().connect_lazy_with(config.database);

    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    tracing::info!(address = %listener.local_addr()?, "Infra listens");
    let (begin_stop, stop_begins) = oneshot::channel::<()>();
    let mut server = pin!(
        axum::serve(
            listener,
            httpapi::router(pool.clone(), has_lock, &config.web)
        )
        .with_graceful_shutdown(async { stop_begins.await.unwrap_or_default() })
        .into_future()
    );
    tokio::select! {
        ended = &mut server => return Ok(ended?),
        error = &mut lock_lost => return Err(error),
        () = stop_signal(&mut terminate, &mut interrupt) => {}
    }
    drop(begin_stop);
    let finish = async {
        server.await?;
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

/// The messages name a setting and never its value, because a value can hold a password.
fn read_config(setting: impl Fn(&str) -> Option<String>) -> Result<Config> {
    let database = setting("DATABASE_URL")
        .filter(|url| !url.is_empty())
        .context("DATABASE_URL is missing")?;
    ensure!(
        database.starts_with("postgres://") || database.starts_with("postgresql://"),
        "DATABASE_URL does not start with postgres:// or postgresql://"
    );
    let parameters = database.split_once('?').map_or("", |(_, query)| query);
    ensure!(
        parameters
            .split('&')
            .filter_map(|parameter| parameter.split('=').next())
            .all(|name| name.is_empty() || DATABASE_PARAMETERS.contains(&name)),
        "DATABASE_URL has an unknown parameter"
    );
    let database = database
        .parse()
        .map_err(|_| anyhow!("DATABASE_URL is not a valid PostgreSQL address"))?;

    ensure!(
        setting("PGSSLMODE").is_none_or(|mode| mode.parse::<PgSslMode>().is_ok()),
        "PGSSLMODE is not a TLS mode of PostgreSQL"
    );

    let listen = setting("INFRA_LISTEN")
        .unwrap_or_else(|| "127.0.0.1:8080".to_owned())
        .parse()
        .map_err(|_| anyhow!("INFRA_LISTEN is not an IP address with a port"))?;

    let web = PathBuf::from(setting("INFRA_WEB_DIR").unwrap_or_else(|| "web/build".to_owned()));
    ensure!(
        Path::is_file(&web.join("index.html")),
        "INFRA_WEB_DIR has no index.html; build the web interface first"
    );
    Ok(Config {
        database,
        listen,
        web,
    })
}

/// The migrations use the connection of the lock, so they can never run without it.
async fn lock_and_migrate(options: &PgConnectOptions) -> Result<PgConnection> {
    let LockAttempt::Taken(mut connection) = try_lock(options).await? else {
        return Err(another_server());
    };
    tracing::info!("the Server has the database lock");
    // Without a time limit, because a migration of much data can take long.
    tracing::info!("database migrations start");
    sqlx::migrate!()
        .run(&mut connection)
        .await
        .context("cannot apply the database migrations")?;
    tracing::info!("database migrations are applied");
    Ok(connection)
}

async fn try_lock(options: &PgConnectOptions) -> Result<LockAttempt> {
    timeout(DATABASE_LIMIT, connect_and_lock(options))
        .await
        .map_err(|_| anyhow!("no answer in {} s", DATABASE_LIMIT.as_secs()))
        .and_then(|answer| answer.map_err(|error| anyhow!("{error}")))
        .context("cannot connect to the database")
}

/// Uses a direct connection: a pool reports a refused connection or a wrong password only as a timeout.
async fn connect_and_lock(options: &PgConnectOptions) -> sqlx::Result<LockAttempt> {
    let mut connection = options.connect().await?;
    sqlx::raw_sql(LOCK_KEEPALIVE)
        .execute(&mut connection)
        .await?;
    // Asked before the lock, because the lost session can end between the two questions.
    let lost_session_holds: bool = sqlx::query_scalar(LOCK_HELD_BY_SESSION)
        .bind(options.get_application_name())
        .fetch_one(&mut connection)
        .await?;
    let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(LOCK_KEY)
        .fetch_one(&mut connection)
        .await?;
    Ok(match (taken, lost_session_holds) {
        (true, _) => LockAttempt::Taken(connection),
        (false, true) => LockAttempt::HeldByLostSession,
        (false, false) => LockAttempt::HeldByAnotherServer,
    })
}

fn another_server() -> anyhow::Error {
    anyhow!("another Infra Server holds the database lock")
}

/// Takes the lock again after each loss. It ends only when another Server has the lock.
async fn keep_lock(
    mut connection: PgConnection,
    options: &PgConnectOptions,
    state: &watch::Sender<bool>,
) -> anyhow::Error {
    loop {
        sleep(LOCK_CHECK_INTERVAL).await;
        let cause = match timeout(LOCK_ANSWER_LIMIT, connection.ping()).await {
            Ok(Ok(())) => continue,
            Ok(Err(error)) => error.to_string(),
            Err(_) => "no answer".to_owned(),
        };
        state.send_replace(false);
        tracing::warn!(cause, "the Server lost the database lock");
        // NOTE: an open socket would keep the lost session, and its lock, alive.
        drop(connection);
        connection = match take_lock_again(options).await {
            Ok(connection) => connection,
            Err(error) => return error,
        };
        state.send_replace(true);
        tracing::info!("the Server has the database lock again");
    }
}

async fn take_lock_again(options: &PgConnectOptions) -> Result<PgConnection> {
    let mut last_cause = String::new();
    loop {
        let cause = match try_lock(options).await {
            Ok(LockAttempt::Taken(connection)) => return Ok(connection),
            Ok(LockAttempt::HeldByAnotherServer) => return Err(another_server()),
            Ok(LockAttempt::HeldByLostSession) => "the lost session still holds it".to_owned(),
            Err(error) => format!("{error:#}"),
        };
        if cause != last_cause {
            tracing::warn!(cause, "the Server cannot take the database lock yet");
            last_cause = cause;
        }
        sleep(LOCK_CHECK_INTERVAL).await;
    }
}

async fn stop_signal(terminate: &mut Signal, interrupt: &mut Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("Infra got a stop signal");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(listen: Option<&str>) -> Result<Config> {
        let web = env::temp_dir().join(format!("infra-config-{}", std::process::id()));
        std::fs::create_dir_all(&web)?;
        std::fs::write(web.join("index.html"), "")?;
        let config = read_config(|name| match name {
            "DATABASE_URL" => Some("postgres://infra@localhost/infra?sslmode=require".to_owned()),
            "INFRA_WEB_DIR" => web.to_str().map(str::to_owned),
            "INFRA_LISTEN" => listen.map(str::to_owned),
            _ => None,
        });
        std::fs::remove_dir_all(&web)?;
        config
    }

    #[test]
    fn only_this_machine_can_connect_by_default() {
        assert_eq!(config(None).unwrap().listen.to_string(), "127.0.0.1:8080");
    }

    #[test]
    fn a_bad_listen_address_is_named() {
        let error = config(Some("localhost")).err().unwrap();
        assert!(error.to_string().contains("INFRA_LISTEN"));
    }
}
