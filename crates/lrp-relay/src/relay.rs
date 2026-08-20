//! The local relay: a websocket endpoint clients can subscribe to directly.
//!
//! Storage is a memory-backed nostr database rebuilt from SQLite at boot, so a `REQ`
//! sees everything the bridge has ever published, not just what arrived since start.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result};
use nostr::Event;
use nostr_relay_builder::prelude::*;

pub struct LocalRelayHandle {
    relay: LocalRelay,
    database: Arc<dyn NostrDatabase>,
}

impl LocalRelayHandle {
    /// Start the relay and repopulate it from previously published events.
    pub async fn start(listen: &str, history: Vec<Event>) -> Result<Self> {
        let addr: SocketAddr = listen
            .parse()
            .with_context(|| format!("LRP_LISTEN={listen:?} is not an address:port"))?;

        let database: Arc<dyn NostrDatabase> = Arc::new(MemoryDatabase::with_opts(
            MemoryDatabaseOptions {
                events: true,
                max_events: None,
            },
        ));

        let restored = history.len();
        for event in history {
            // Failing to restore one event should not stop the relay coming up.
            if let Err(e) = database.save_event(&event).await {
                log::warn!("could not restore event into the relay: {e}");
            }
        }

        let builder = RelayBuilder::default()
            .addr(addr.ip() as IpAddr)
            .port(addr.port())
            .database(database.clone());

        let relay = LocalRelay::new(builder);
        relay.run().await.context("could not start the local relay")?;
        log::info!(
            "local relay listening on {} ({} event(s) restored)",
            relay.url().await,
            restored
        );

        Ok(LocalRelayHandle { relay, database })
    }

    /// Store an event and push it to any live subscription that matches.
    pub async fn ingest(&self, event: &Event) -> Result<()> {
        self.database
            .save_event(event)
            .await
            .map_err(|e| anyhow::anyhow!("could not store event for the relay: {e}"))?;
        self.relay.notify_event(event.clone());
        Ok(())
    }

    pub fn shutdown(&self) {
        self.relay.shutdown();
    }
}
