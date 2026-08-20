//! Forwarding verified events on to configured nostr relays.

use std::time::Duration;

use anyhow::{Context, Result};
use nostr::Event;
use nostr_sdk::Client;

pub struct Forwarder {
    client: Option<Client>,
    relays: Vec<String>,
}

impl Forwarder {
    /// Connect to the configured relays. An empty list disables forwarding.
    pub async fn connect(relays: &[String]) -> Result<Self> {
        if relays.is_empty() {
            log::info!("no forward relays configured; events will only be served locally");
            return Ok(Forwarder {
                client: None,
                relays: Vec::new(),
            });
        }

        let client = Client::default();
        for url in relays {
            client
                .add_relay(url.as_str())
                .await
                .with_context(|| format!("could not add relay {url}"))?;
        }
        // `connect` is fire and forget, which would race the first publish and report
        // a spurious failure. Wait for the connections, and say which ones came up.
        let output = client.try_connect(Duration::from_secs(10)).await;
        log::info!(
            "forwarding to {}/{} relay(s): {}",
            output.success.len(),
            relays.len(),
            relays.join(", ")
        );
        for (url, err) in output.failed.iter() {
            log::warn!("relay {url} did not connect: {err}");
        }

        Ok(Forwarder {
            client: Some(client),
            relays: relays.to_vec(),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.client.is_some()
    }

    /// Publish an event, returning whether at least one relay accepted it.
    ///
    /// A relay being unreachable is not fatal — the event is already durable in our
    /// store and served locally — but the caller needs the answer so it can keep the
    /// event queued for retry rather than dropping it.
    pub async fn publish(&self, event: &Event) -> bool {
        let Some(client) = &self.client else {
            // Forwarding is disabled, so there is nothing left to retry.
            return true;
        };
        match client.send_event(event).await {
            Ok(output) => {
                let accepted = !output.success.is_empty();
                if accepted {
                    log::info!(
                        "forwarded {} to {}/{} relay(s)",
                        event.id,
                        output.success.len(),
                        self.relays.len()
                    );
                } else {
                    log::warn!("no relay accepted {}, will retry", event.id);
                }
                for (url, err) in output.failed.iter() {
                    log::warn!("relay {url} rejected {}: {err}", event.id);
                }
                accepted
            }
            Err(e) => {
                log::warn!("could not forward {}, will retry: {e}", event.id);
                false
            }
        }
    }
}
