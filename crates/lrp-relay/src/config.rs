//! Configuration, read from the environment so the container needs nothing else.
//!
//! For convenience outside Docker a `.env` file in the working directory is loaded
//! first. Real environment variables always win over it, so exporting a variable
//! overrides the file rather than the other way round.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use lwk_common::Network;

/// Load a `.env` from the working directory, if there is one, and return the path
/// it came from. Existing environment variables are left alone: the file fills in
/// what the environment does not already say. A malformed file is an error rather
/// than a silent partial load — the usual symptom otherwise is a missing variable
/// far from its cause.
///
/// Call this before the logger is built, so `RUST_LOG` in the file takes effect.
pub fn load_dotenv() -> Result<Option<PathBuf>> {
    match dotenvy::dotenv() {
        Ok(path) => Ok(Some(path)),
        Err(e) if e.not_found() => Ok(None),
        Err(e) => Err(anyhow::Error::new(e).context("could not read .env")),
    }
}

/// Which chain to watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkArg {
    Testnet,
    Mainnet,
    Regtest,
}

impl NetworkArg {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "testnet" | "liquid-testnet" => Ok(NetworkArg::Testnet),
            "mainnet" | "liquid" => Ok(NetworkArg::Mainnet),
            "regtest" | "liquid-regtest" => Ok(NetworkArg::Regtest),
            other => bail!("unknown network {other:?}; expected testnet, mainnet or regtest"),
        }
    }

    pub fn to_lwk(self) -> Network {
        match self {
            NetworkArg::Testnet => Network::TestnetLiquid,
            NetworkArg::Mainnet => Network::Liquid,
            NetworkArg::Regtest => Network::default_regtest(),
        }
    }

    pub fn default_electrum(self) -> Result<&'static str> {
        match self {
            NetworkArg::Testnet => Ok(lwk_common::electrum_ssl::LIQUID_TESTNET_SOCKET),
            NetworkArg::Mainnet => Ok(lwk_common::electrum_ssl::LIQUID_SOCKET),
            NetworkArg::Regtest => bail!("regtest has no default Electrum server, set LRP_ELECTRUM_URL"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// The watch-only descriptor. With a wildcard it watches the whole wallet;
    /// without one it watches a single address.
    pub descriptor: String,
    pub network: NetworkArg,
    pub electrum_url: String,
    /// Electrum sockets are TLS everywhere except a local regtest node.
    pub electrum_tls: bool,
    pub poll_interval: Duration,
    /// How deep an output must be before its message is published. Publishing is
    /// irreversible, so this guards against reorgs.
    pub confirmations: u32,
    /// Relays to forward events to. Empty disables forwarding.
    pub forward_relays: Vec<String>,
    /// Address for the local relay's websocket and HTTP endpoints.
    pub listen: String,
    pub data_dir: PathBuf,
    pub serve_relay: bool,
}

fn var(key: &str) -> Option<String> {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => None,
    }
}

fn parse_var<T: std::str::FromStr>(key: &str, default: T) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    match var(key) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .map_err(|e| anyhow::anyhow!("{key}={v:?} is not valid: {e}")),
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let descriptor = var("LRP_DESCRIPTOR").context(
            "LRP_DESCRIPTOR is required: the watch-only descriptor to follow, e.g. \
             ct(slip77(<key>),elwpkh(<xpub>/<0;1>/*)). A descriptor without a wildcard \
             watches a single address.",
        )?;

        let network = match var("LRP_NETWORK") {
            Some(n) => NetworkArg::parse(&n)?,
            None => NetworkArg::Testnet,
        };

        let (electrum_url, electrum_tls) = match var("LRP_ELECTRUM_URL") {
            // An explicitly configured server is assumed plaintext unless it is asked
            // for over TLS, since the usual reason to set it is a local node.
            Some(u) => {
                let tls = var("LRP_ELECTRUM_TLS")
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                (u, tls)
            }
            None => (network.default_electrum()?.to_string(), true),
        };

        let forward_relays = var("LRP_RELAYS")
            .map(|v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let serve_relay = var("LRP_SERVE_RELAY")
            .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false")))
            .unwrap_or(true);

        let config = Config {
            descriptor,
            network,
            electrum_url,
            electrum_tls,
            poll_interval: Duration::from_secs(parse_var("LRP_POLL_INTERVAL_SECS", 30u64)?),
            confirmations: parse_var("LRP_CONFIRMATIONS", 2u32)?,
            forward_relays,
            listen: var("LRP_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".to_string()),
            data_dir: var("LRP_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("data")),
            serve_relay,
        };

        if config.forward_relays.is_empty() && !config.serve_relay {
            bail!(
                "nothing to do: set LRP_RELAYS to forward events, or leave LRP_SERVE_RELAY \
                 enabled to serve them locally"
            );
        }
        Ok(config)
    }

    /// One-line summary for the startup log, with nothing secret in it.
    pub fn summary(&self) -> String {
        format!(
            "network={:?} electrum={} poll={}s confirmations={} forward_to={} serve_relay={} listen={}",
            self.network,
            self.electrum_url,
            self.poll_interval.as_secs(),
            self.confirmations,
            if self.forward_relays.is_empty() {
                "none".to_string()
            } else {
                self.forward_relays.join(",")
            },
            self.serve_relay,
            self.listen,
        )
    }
}
