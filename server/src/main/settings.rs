//! The settings of the Server, from its environment. A message names a setting and never its value.

use std::env;
use std::net::{Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use axum::http::HeaderValue;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use url::{Host, Url};

use crate::secrets::MasterKey;
use crate::vulndata;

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

const AGENT_ADDRESS: &str = "INFRA_AGENT_ADDRESS";
const AGENT_PORT: u16 = 8443;
/// The longest name that DNS permits.
const HOST_LIMIT: usize = 253;

const DATA_SOURCE: &str = "INFRA_DATA_SOURCE";
const ANCHORE: &str = "https://grype.anchore.io/databases/v6/latest.json";
/// Below the build output, so that a checkout never takes 4 GB of data for a source file.
const DATA_FOLDER: &str = "target/vulnerability-data";
const GRYPE: &str = "INFRA_GRYPE";

pub struct Config {
    pub database: PgConnectOptions,
    pub listen: SocketAddr,
    /// The `Origin` of each page of Infra, from `INFRA_URL`.
    pub origin: HeaderValue,
    /// Where an Agent can connect.
    pub agent_listen: SocketAddr,
    /// The host and the port in the command that joins a Machine.
    pub agent_address: String,
    pub web: PathBuf,
    pub master_key: MasterKey,
    pub data: vulndata::Settings,
}

/// A value that is no UTF-8 is wrong and not missing, so the check of the setting must see it.
pub fn setting(name: &str) -> Option<String> {
    Some(env::var_os(name)?.to_string_lossy().into_owned())
}

/// The messages name a setting and never its value, because a value can hold a password.
pub fn read_config(setting: impl Fn(&str) -> Option<String>) -> Result<Config> {
    let database = read_database(&setting)?;
    let listen = read_listen(&setting, "INFRA_LISTEN", "127.0.0.1:8080")?;
    let agent_listen = read_listen(&setting, "INFRA_AGENT_LISTEN", "127.0.0.1:8443")?;
    let url = read_url(setting("INFRA_URL"))?;
    let origin = HeaderValue::try_from(url.origin().ascii_serialization())
        .map_err(|_| anyhow!("INFRA_URL is not usable as an origin"))?;
    let agent_address = read_agent_address(setting(AGENT_ADDRESS), &url)?;
    let web = PathBuf::from(setting("INFRA_WEB_DIR").unwrap_or_else(|| "web/build".to_owned()));
    ensure!(
        Path::is_file(&web.join("index.html")),
        "INFRA_WEB_DIR has no index.html; build the web interface first"
    );
    let data = vulndata::Settings {
        source: read_data_source(given(&setting, DATA_SOURCE))?,
        folder: read_data_folder(given(&setting, "INFRA_DATA_DIR"))?,
        grype: find_grype(given(&setting, GRYPE), setting("PATH"))?,
    };
    Ok(Config {
        database,
        listen,
        origin,
        agent_listen,
        agent_address,
        web,
        master_key: MasterKey::read(setting)?,
        data,
    })
}

/// Compose gives an empty text for a setting that is not there.
fn given(setting: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    setting(name).filter(|value| !value.is_empty())
}

/// The address of the listing. Without TLS, anybody on the way could give other data with its own checksum.
fn read_data_source(setting: Option<String>) -> Result<Url> {
    let source = Url::parse(setting.as_deref().unwrap_or(ANCHORE))
        .map_err(|_| anyhow!("{DATA_SOURCE} is not an address"))?;
    ensure!(
        source.scheme() == "https" || (source.scheme() == "http" && is_this_machine(&source)),
        "{DATA_SOURCE} does not start with https://, which only an address of this machine can leave out"
    );
    // NOTE: Settings shows the address to everybody, so it must not have a secret.
    ensure!(
        source.username().is_empty()
            && source.password().is_none()
            && source.query().is_none()
            && source.fragment().is_none(),
        "{DATA_SOURCE} has a user, a password, a query or a fragment"
    );
    Ok(source)
}

/// The full path, because Grype starts in another folder.
fn read_data_folder(setting: Option<String>) -> Result<PathBuf> {
    let folder = setting.unwrap_or_else(|| DATA_FOLDER.to_owned());
    std::path::absolute(folder).context("INFRA_DATA_DIR is not usable as a folder")
}

/// A path, or a name in `PATH`. NOTE: Grype starts without an environment, which a shim of mise needs.
fn find_grype(setting: Option<String>, path: Option<String>) -> Result<PathBuf> {
    let grype = setting.unwrap_or_else(|| "grype".to_owned());
    let places = if grype.contains('/') {
        vec![PathBuf::from(&grype)]
    } else {
        let folders = path.unwrap_or_default();
        env::split_paths(&folders)
            .map(|folder| folder.join(&grype))
            .collect()
    };
    let is_program = |place: &PathBuf| {
        let file = place.metadata();
        file.is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
    };
    let found = places.into_iter().find(is_program);
    let found = found.with_context(|| format!("{GRYPE} names no program that can start"))?;
    std::path::absolute(found).with_context(|| format!("{GRYPE} is not usable as a path"))
}

fn read_listen(
    setting: &impl Fn(&str) -> Option<String>,
    name: &str,
    default: &str,
) -> Result<SocketAddr> {
    setting(name)
        .unwrap_or_else(|| default.to_owned())
        .parse()
        .map_err(|_| anyhow!("{name} is not an IP address with a port"))
}

/// The only settings that the command needs.
pub fn read_database(setting: &impl Fn(&str) -> Option<String>) -> Result<PgConnectOptions> {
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
    Ok(database)
}

fn is_this_machine(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// The browser sends the session cookie only over https or to this machine, so each other address is useless.
fn read_url(setting: Option<String>) -> Result<Url> {
    let url = setting.unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
    let url = Url::parse(&url).map_err(|_| anyhow!("INFRA_URL is not an address"))?;
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && is_this_machine(&url)),
        "INFRA_URL does not start with https://, which only an address of this machine can leave out"
    );
    ensure!(
        url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none(),
        "INFRA_URL has more than a scheme, a host and a port"
    );
    Ok(url)
}

/// Without the setting, the host of `INFRA_URL`. Compose gives an empty text for a setting that is not there.
/// NOTE: a person runs this text as root in a shell, and `INFRA_URL` permits signs such as `$` and `;` in its host.
fn read_agent_address(setting: Option<String>, url: &Url) -> Result<String> {
    let Some(address) = setting.filter(|address| !address.is_empty()) else {
        let host = url.host_str().unwrap_or_default();
        let address = format!("{host}:{AGENT_PORT}");
        ensure!(
            is_agent_address(&address),
            "the host of INFRA_URL is not usable in a command; set {AGENT_ADDRESS}"
        );
        return Ok(address);
    };
    ensure!(
        is_agent_address(&address),
        "{AGENT_ADDRESS} is not a host and a port, for example infra.example:{AGENT_PORT}"
    );
    Ok(address)
}

fn is_agent_address(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    let is_port = port.bytes().all(|sign| sign.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port > 0);
    let in_brackets = host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']'));
    let is_host = in_brackets.map_or_else(
        || {
            let is_sign = |sign: u8| sign.is_ascii_alphanumeric() || b".-_".contains(&sign);
            // A first `-` would make the address an option of the command.
            host.starts_with(|sign: char| sign.is_ascii_alphanumeric())
                && host.len() <= HOST_LIMIT
                && host.bytes().all(is_sign)
        },
        |ip| ip.parse::<Ipv6Addr>().is_ok(),
    );
    // The Agent reads the address as a URL too, which refuses for example 256.1.1.1.
    is_port && is_host && Url::parse(&format!("https://{address}")).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    /// The settings that a test names, and each one that the Server needs.
    fn config(settings: &[(&str, &str)]) -> Result<Config> {
        let web = env::temp_dir().join(format!("infra-config-{}", std::process::id()));
        std::fs::create_dir_all(&web)?;
        std::fs::write(web.join("index.html"), "")?;
        // Made at run time, because CodeQL refuses a secret in the code of a test too.
        let mut key = [0; 32];
        aws_lc_rs::rand::fill(&mut key)?;
        let config = read_config(|name| match name {
            "DATABASE_URL" => Some("postgres://infra@localhost/infra?sslmode=require".to_owned()),
            "INFRA_WEB_DIR" => web.to_str().map(str::to_owned),
            secrets::KEY => Some(STANDARD.encode(key)),
            GRYPE if !settings.iter().any(|(setting, _)| *setting == GRYPE) => {
                Some("/bin/sh".to_owned())
            }
            _ => {
                let mut named = settings.iter().filter(|(setting, _)| *setting == name);
                named.next().map(|(_, value)| (*value).to_owned())
            }
        });
        std::fs::remove_dir_all(&web)?;
        config
    }

    #[test]
    fn only_this_machine_can_connect_by_default() {
        let config = config(&[]).unwrap();
        assert_eq!(config.listen.to_string(), "127.0.0.1:8080");
        assert_eq!(config.agent_listen.to_string(), "127.0.0.1:8443");
        assert_eq!(config.agent_address, "127.0.0.1:8443");
    }

    #[test]
    fn the_command_has_the_address_of_the_settings() {
        let url = ("INFRA_URL", "https://infra.example");
        let by_default = config(&[url]).unwrap();
        assert_eq!(by_default.agent_address, "infra.example:8443");
        let named = config(&[url, (AGENT_ADDRESS, "agents.example:9443")]).unwrap();
        assert_eq!(named.agent_address, "agents.example:9443");
        let unsafe_url = config(&[("INFRA_URL", "https://$(id).example")]);
        let error = unsafe_url.err().unwrap().to_string();
        assert!(error.contains(AGENT_ADDRESS), "{error}");
    }

    #[test]
    fn the_address_for_agents_has_the_host_of_infra_url() {
        let name_of = |length| format!("{}:8443", &"a.".repeat(127)[..length]);
        let (longest, too_long) = (name_of(HOST_LIMIT), name_of(HOST_LIMIT + 1));
        for (url, setting, expected) in [
            ("http://127.0.0.1:8080", None, Some("127.0.0.1:8443")),
            (
                "https://Infra.Example:9000",
                Some(""),
                Some("infra.example:8443"),
            ),
            ("http://[::1]:8080", None, Some("[::1]:8443")),
            (
                "https://infra.example",
                Some("agents.example:9443"),
                Some("agents.example:9443"),
            ),
            // Each of these is a good address for a browser, and a shell runs a part of it.
            ("https://$(id).example", None, None),
            ("https://a;id.example", None, None),
            (
                "https://a;id.example",
                Some("infra.example:8443"),
                Some("infra.example:8443"),
            ),
            ("https://infra.example", Some("-x:8443"), None),
            ("https://infra.example", Some("infra.example:+8443"), None),
            ("https://infra.example", Some("256.1.1.1:8443"), None),
            ("https://infra.example", Some(&longest), Some(&longest)),
            ("https://infra.example", Some(&too_long), None),
        ] {
            let read = read_url(Some(url.to_owned())).unwrap();
            let address = read_agent_address(setting.map(str::to_owned), &read);
            assert_eq!(address.ok().as_deref(), expected, "{url} {setting:?}");
        }
    }

    #[test]
    fn the_origin_is_what_a_browser_sends() {
        for (setting, expected) in [
            (None, "http://127.0.0.1:8080"),
            (Some("https://Infra.Example:443/"), "https://infra.example"),
            (
                Some("https://infra.example:8443"),
                "https://infra.example:8443",
            ),
            (Some("http://[::1]:80"), "http://[::1]"),
        ] {
            let url = read_url(setting.map(str::to_owned)).unwrap();
            assert_eq!(url.origin().ascii_serialization(), expected);
        }
    }

    #[test]
    fn the_source_of_the_data_is_https_or_this_machine_and_has_no_secret() {
        assert_eq!(config(&[]).unwrap().data.source.as_str(), ANCHORE);
        let empty = config(&[(DATA_SOURCE, "")]).unwrap();
        assert_eq!(empty.data.source.as_str(), ANCHORE);
        for good in [
            "https://data.example/grype/latest.json",
            "http://127.0.0.1:9000/latest.json",
            "http://localhost/latest.json",
            "http://[::1]/latest.json",
        ] {
            let read = config(&[(DATA_SOURCE, good)]).unwrap();
            assert_eq!(read.data.source.as_str(), good);
        }
        for bad in [
            "http://data.example/hidden.json",
            "http://10.0.0.1/hidden.json",
            "https://hidden@data.example/latest.json",
            "https://user:hidden@data.example/latest.json",
            "https://data.example/latest.json?token=hidden",
            "https://data.example/latest.json#hidden",
            "ftp://127.0.0.1/hidden.json",
            "file:///hidden.json",
            "hidden",
        ] {
            let error = config(&[(DATA_SOURCE, bad)]).err().unwrap();
            let error = format!("{error:#}");
            assert!(error.contains(DATA_SOURCE), "{bad}: {error}");
            assert!(!error.contains("hidden"), "{bad}: {error}");
        }
    }

    #[test]
    fn grype_is_a_path_or_a_name_in_path() {
        let found = config(&[(GRYPE, "sh"), ("PATH", "/no-such-folder:/bin")]).unwrap();
        assert_eq!(found.data.grype, Path::new("/bin/sh"));
        assert_eq!(config(&[]).unwrap().data.grype, Path::new("/bin/sh"));
        for (grype, path) in [
            ("sh", ""),
            ("", "/no-such-folder"),
            ("/bin/no-hidden-program", "/bin"),
            // A file that is no program, and a folder.
            ("/etc/passwd", ""),
            ("/bin", ""),
        ] {
            let error = config(&[(GRYPE, grype), ("PATH", path)]).err().unwrap();
            let error = format!("{error:#}");
            assert!(error.contains(GRYPE), "{grype}: {error}");
            assert!(!error.contains("hidden"), "{grype}: {error}");
        }
    }

    #[test]
    fn a_bad_listen_address_is_named() {
        let error = config(&[("INFRA_LISTEN", "localhost")]).err().unwrap();
        assert!(error.to_string().contains("INFRA_LISTEN"));
    }
}
