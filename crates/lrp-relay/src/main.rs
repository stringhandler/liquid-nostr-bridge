//! Watches a Liquid descriptor for messages embedded in rangeproofs and republishes
//! them as nostr events — forwarding to configured relays and serving a local
//! websocket. See the README at the repository root.

mod carrier;
mod config;
mod publish;
mod relay;
mod store;
mod watcher;

use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::mpsc;

use crate::config::Config;
use crate::publish::Forwarder;
use crate::relay::LocalRelayHandle;
use crate::store::Store;
use crate::watcher::{Found, Watcher};

/// How often to re-attempt events that no relay accepted.
const RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// The relay is configured entirely from the environment, so that a container needs
/// no arguments and there is only ever one place a setting comes from. This parser
/// therefore takes no options: it exists so `--help` documents the variables and
/// `--version` answers.
#[derive(Parser)]
#[command(
    name = "lrp-relay",
    about = "Watch a Liquid descriptor and republish embedded nostr events",
    version,
    after_help = ENV_HELP
)]
struct Cli {}

const ENV_HELP: &str = "\
Configuration (environment variables, or a .env in the working directory; the
environment wins over the file):

  LRP_DESCRIPTOR            required. Watch-only descriptor. With a wildcard it
                            follows the whole wallet, without one a single address.
  LRP_NETWORK               testnet (default), mainnet or regtest.
  LRP_ELECTRUM_URL          Electrum socket. Defaults to Blockstream's server for
                            the network; regtest has no default.
  LRP_ELECTRUM_TLS          TLS for an explicitly set server. Default false.
  LRP_RELAYS                comma-separated relays to forward to. Empty disables
                            forwarding.
  LRP_SERVE_RELAY           serve the local websocket. Default true.
  LRP_LISTEN                address for the local relay. Default 0.0.0.0:8080.
  LRP_POLL_INTERVAL_SECS    how often to scan the chain. Default 30.
  LRP_CONFIRMATIONS         depth required before publishing. Default 2.
  LRP_DATA_DIR              SQLite state and wallet cache. Default /data.
  RUST_LOG                  log filter. Default info.

The descriptor is a view key: it can read, never spend.";

#[tokio::main]
async fn main() -> Result<()> {
    // Before anything else, so --help and --version answer even if the environment
    // or the .env is unusable.
    Cli::parse();

    // Before the logger, so RUST_LOG in the file applies to this run.
    let dotenv = config::load_dotenv()?;
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    if let Some(path) = dotenv {
        log::info!("loaded {} (the environment overrides it)", path.display());
    }

    // Two crypto providers are compiled in — `electrum-client` asks for rustls with
    // `ring`, while `tokio-tungstenite` (under nostr-sdk) pulls rustls' defaults,
    // which include `aws-lc-rs`. rustls only auto-selects when exactly one is
    // present, so it panics on the first handshake that does not name one. Electrum
    // names `ring` itself and is unaffected; the `wss://` forward path uses the
    // process-level default and is not. Pick `ring` here, to match Electrum, before
    // anything opens a connection. An error means a provider is already installed,
    // which is equally fine.
    if rustls::crypto::ring::default_provider().install_default().is_err() {
        log::debug!("a rustls crypto provider was already installed");
    }

    let config = Config::from_env()?;
    log::info!("lrp-relay starting: {}", config.summary());
    log::info!(
        "payload budget: {} bytes per output, about {} bytes of event content",
        lrp_core::MAX_PAYLOAD,
        carrier::content_budget()
    );

    let store = Store::open(&config.data_dir)?;
    log::info!("{} event(s) already published", store.count()?);

    let local = if config.serve_relay {
        Some(LocalRelayHandle::start(&config.listen, store.all_events()?).await?)
    } else {
        None
    };
    let forwarder = Forwarder::connect(&config.forward_relays).await?;
    if !forwarder.is_enabled() && local.is_none() {
        anyhow::bail!("neither forwarding nor the local relay is enabled");
    }

    // The chain watcher is blocking, so it runs on its own thread and hands findings
    // to the async side. An Electrum stall cannot then wedge the relay.
    let (tx, mut rx) = mpsc::unbounded_channel::<Found>();
    let watcher_config = config.clone();
    std::thread::spawn(move || watch_loop(watcher_config, tx));

    let mut retry = tokio::time::interval(RETRY_INTERVAL);
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            found = rx.recv() => {
                let Some(found) = found else { break };
                if let Err(e) = handle(&found, &store, &local, &forwarder).await {
                    log::warn!("{}: {e:#}", found.outpoint);
                }
            }
            _ = retry.tick() => retry_pending(&store, &forwarder).await,
        }
    }

    log::error!("the watcher stopped; shutting down");
    if let Some(local) = &local {
        local.shutdown();
    }
    Ok(())
}

/// Turn one discovered output into a published event, exactly once.
async fn handle(
    found: &Found,
    store: &Store,
    local: &Option<LocalRelayHandle>,
    forwarder: &Forwarder,
) -> Result<()> {
    if store.is_published(&found.outpoint)? {
        return Ok(());
    }

    let event = carrier::parse(&found.payload)
        .with_context(|| format!("{} carries an unusable payload", found.outpoint))?;

    log::info!(
        "{}: event {} from {} ({} sat, height {})",
        found.outpoint,
        event.id,
        event.pubkey,
        found.value,
        found.height
    );

    if let Some(local) = local {
        local.ingest(&event).await?;
    }
    let forwarded = forwarder.publish(&event).await;

    // Recorded last: a crash before this republishes once, which is far better than
    // recording first and losing the event entirely. An event no relay accepted is
    // recorded as not-yet-forwarded, so the retry pass picks it up.
    store.record(&found.outpoint, found.height, &event, forwarded)?;
    Ok(())
}

/// Re-attempt events that no relay has accepted yet.
async fn retry_pending(store: &Store, forwarder: &Forwarder) {
    if !forwarder.is_enabled() {
        return;
    }
    let pending = match store.pending_forward() {
        Ok(p) => p,
        Err(e) => {
            log::warn!("could not read the retry queue: {e:#}");
            return;
        }
    };
    if pending.is_empty() {
        return;
    }

    log::info!("retrying {} unforwarded event(s)", pending.len());
    for (outpoint, event) in pending {
        if forwarder.publish(&event).await {
            if let Err(e) = store.mark_forwarded(&outpoint) {
                log::warn!("{outpoint}: forwarded but could not record it: {e:#}");
            }
        }
    }
}

/// Poll the chain forever, reporting anything that carries a message.
fn watch_loop(config: Config, tx: mpsc::UnboundedSender<Found>) {
    let mut watcher = None;
    loop {
        // Build the watcher lazily so a node that is not up yet is retried rather
        // than being a startup failure.
        if watcher.is_none() {
            match Watcher::new(&config) {
                Ok(w) => watcher = Some(w),
                Err(e) => {
                    log::warn!("could not start watching, retrying: {e:#}");
                    std::thread::sleep(config.poll_interval);
                    continue;
                }
            }
        }

        match watcher.as_mut().unwrap().scan() {
            Ok((found, stats)) => {
                log::debug!(
                    "scan at tip {}: {} tx(s), {} own output(s), {} with a message, \
                     {} tx(s) too shallow, {} unreadable",
                    stats.tip,
                    stats.txs,
                    stats.outputs,
                    stats.found,
                    stats.too_shallow,
                    stats.failed
                );
                for f in found {
                    if tx.send(f).is_err() {
                        return; // the main loop is gone
                    }
                }
            }
            Err(e) => {
                log::warn!("scan failed, will retry: {e:#}");
                // Drop the client so a dead connection is rebuilt next time round.
                watcher = None;
            }
        }
        std::thread::sleep(config.poll_interval);
    }
}
